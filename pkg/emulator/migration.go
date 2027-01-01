package emulator

import (
	"bytes"
	"slices"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	arkscript "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// MigrationRequest describes a tx that an arkade script rejected and where every input running
// an arkade script only moves, with its amount and assets, to its own output locked by the
// input taptree where ReplacedKeys changed, at least one in every collaborative leaf, and
// KeptKeys did not. The caller may sign SignRequests only if every replaced key is one of its
// deprecated keys replaced by its current key and no kept key is one of its deprecated keys,
// and must fail otherwise. A key is either plain or tweaked by one of ScriptHashes.
type MigrationRequest struct {
	ReplacedKeys []ReplacedKey
	KeptKeys     []*btcec.PublicKey
	ScriptHashes [][]byte
	SignRequests []SignRequest
}

type ReplacedKey struct {
	Old, New *btcec.PublicKey
}

type packetInput struct {
	packet *psbt.Packet
	index  int
}

type migratingInput struct {
	vin       int
	script    *arkade.ArkadeScript
	vtxoSpend packetInput
	toSign    []packetInput
}

func newOffchainMigrationRequest(
	arkPtx *psbt.Packet, checkpoints map[string]*psbt.Packet,
	prevOutFetcher *mapArkPrevOutFetcher, scripts []packetScript,
) *MigrationRequest {
	inputs := make([]migratingInput, 0, len(scripts))
	for _, s := range scripts {
		checkpointOutpoint := arkPtx.UnsignedTx.TxIn[s.vin].PreviousOutPoint
		checkpoint := checkpoints[checkpointOutpoint.Hash.String()]
		if validateCheckpoint(
			arkPtx, s.vin, checkpoint, prevOutFetcher.fetchVtxoPrevOut(checkpointOutpoint),
			s.script.TapLeaf(),
		) != nil {
			return nil
		}
		vtxoSpend := packetInput{checkpoint, 0}
		inputs = append(inputs, migratingInput{
			vin: s.vin, script: s.script, vtxoSpend: vtxoSpend,
			toSign: []packetInput{{arkPtx, s.vin}, vtxoSpend},
		})
	}
	return newMigrationRequest(arkPtx, inputs)
}

func newOnchainMigrationRequest(tx *psbt.Packet, scripts []packetScript) *MigrationRequest {
	inputs := make([]migratingInput, 0, len(scripts))
	for _, s := range scripts {
		vtxoSpend := packetInput{tx, s.vin}
		inputs = append(inputs, migratingInput{
			vin: s.vin, script: s.script, vtxoSpend: vtxoSpend, toSign: []packetInput{vtxoSpend},
		})
	}
	return newMigrationRequest(tx, inputs)
}

func newMigrationRequest(tx *psbt.Packet, inputs []migratingInput) *MigrationRequest {
	if len(tx.Outputs) != len(tx.UnsignedTx.TxOut) {
		return nil
	}
	ext, err := extension.NewExtensionFromTx(tx.UnsignedTx)
	if err != nil {
		return nil
	}

	migration := &MigrationRequest{}
	migratedFrom := make(map[int]int, len(inputs))
	for _, input := range inputs {
		for _, signed := range input.toSign {
			request, err := newSignRequest(signed.packet, signed.index, input.script)
			if err != nil {
				return nil
			}
			migration.SignRequests = append(migration.SignRequests, *request)
		}

		spend := input.vtxoSpend
		vtxoTrees, err := txutils.GetArkPsbtFields(
			spend.packet, spend.index, txutils.VtxoTaprootTreeField,
		)
		if err != nil || len(vtxoTrees) != 1 {
			return nil
		}
		vtxo := spend.packet.Inputs[spend.index].WitnessUtxo
		if !isTapTreeOf(vtxo.PkScript, vtxoTrees[0]) {
			return nil
		}
		revealedHashes, err := txutils.GetArkPsbtFields(tx, input.vin, txutils.ArkadeTweakField)
		if err != nil {
			return nil
		}

		vout, replaced, kept := migratedOutput(tx, migratedFrom, vtxo, vtxoTrees[0])
		if len(replaced) == 0 {
			return nil
		}
		migratedFrom[vout] = input.vin
		migration.ReplacedKeys = append(migration.ReplacedKeys, replaced...)
		migration.KeptKeys = append(migration.KeptKeys, kept...)
		migration.ScriptHashes = append(
			append(migration.ScriptHashes, slices.Concat(revealedHashes...)...), input.script.Hash(),
		)
	}
	if !keepsAssets(ext.GetAssetPacket(), migratedFrom) {
		return nil
	}
	return migration
}

func migratedOutput(
	tx *psbt.Packet, migratedFrom map[int]int, vtxo *wire.TxOut, vtxoTree txutils.TapTree,
) (vout int, replaced []ReplacedKey, kept []*btcec.PublicKey) {
	for vout, out := range tx.UnsignedTx.TxOut {
		if _, taken := migratedFrom[vout]; taken || out.Value != vtxo.Value {
			continue
		}
		outTree, err := txutils.DecodeTapTree(tx.Outputs[vout].TaprootTapTree)
		if err != nil || !isTapTreeOf(out.PkScript, outTree) {
			continue
		}
		if replaced, kept := replacedKeys(vtxoTree, outTree); len(replaced) > 0 {
			return vout, replaced, kept
		}
	}
	return 0, nil, nil
}

func replacedKeys(
	vtxoTree, outputTree txutils.TapTree,
) (replaced []ReplacedKey, kept []*btcec.PublicKey) {
	vtxoScript, outputScript := &arkscript.TapscriptsVtxoScript{}, &arkscript.TapscriptsVtxoScript{}
	if vtxoScript.Decode(vtxoTree) != nil || outputScript.Decode(outputTree) != nil ||
		len(vtxoScript.Closures) != len(outputScript.Closures) {
		return nil, nil
	}
	collaborative := vtxoScript.ForfeitClosures()
	for i, closure := range vtxoScript.Closures {
		keys := arkscript.ClosureKeys(closure)
		newKeys := arkscript.ClosureKeys(outputScript.Closures[i])
		if len(keys) != len(newKeys) {
			return nil, nil
		}
		replacedBefore := len(replaced)
		for j, key := range keys {
			if key.IsEqual(newKeys[j]) {
				kept = append(kept, key)
				continue
			}
			replaced = append(replaced, ReplacedKey{Old: key, New: newKeys[j]})
			keys[j] = newKeys[j]
		}
		if len(replaced) == replacedBefore && slices.Contains(collaborative, closure) {
			return nil, nil
		}
	}
	if substituted, err := vtxoScript.Encode(); err != nil || !slices.Equal(substituted, outputTree) {
		return nil, nil
	}
	return replaced, kept
}

func keepsAssets(packet asset.Packet, migratedFrom map[int]int) bool {
	for _, group := range packet {
		if len(group.Inputs) != len(group.Outputs) {
			return false
		}
		for _, output := range group.Outputs {
			vin, migrated := migratedFrom[int(output.Vout)]
			source := asset.AssetInput{
				Type: asset.AssetInputTypeLocal, Vin: uint16(vin), Amount: output.Amount,
			}
			if !migrated || !slices.Contains(group.Inputs, source) {
				return false
			}
		}
	}
	return true
}

func isTapTreeOf(pkScript []byte, tapTree txutils.TapTree) bool {
	vtxoScript, err := arkscript.ParseVtxoScript(tapTree)
	if err != nil {
		return false
	}
	tapKey, _, err := vtxoScript.TapTree()
	if err != nil {
		return false
	}
	tapTreePkScript, err := arkscript.P2TRScript(tapKey)
	return err == nil && bytes.Equal(tapTreePkScript, pkScript)
}
