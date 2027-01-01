package emulator

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	arkscript "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

const (
	covenantVtxoAmount   = int64(100_000)
	vtxoAssetAmount      = uint64(21)
	scriptExecutionError = "failed to execute arkade script"
)

var (
	currentSignerKey    = testPrivateKey(0x11)
	deprecatedSignerKey = testPrivateKey(0x22)
	vtxoOwnerKey        = testPrivateKey(0x33)
	strangerKey         = testPrivateKey(0x44)
	exitDelay           = arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 512}
)

type migrationTx struct {
	revealedScriptHashes [][]byte
	output               *arkscript.TapscriptsVtxoScript
	revealedOutput       *arkscript.TapscriptsVtxoScript
	revealedVtxo         *arkscript.TapscriptsVtxoScript
	hidesOutputTapTree   bool
	hidesPrevArkTx       bool
	extraInputs          int
	extraOutputs         int
	satisfiedInputs      int
	feeInputs            int
	burntAmount          int64
	lastCheckpointBurn   int64
	issuesAsset          bool
	assetOutputs         map[uint16]uint64
}

func TestEmulateOffchainTxMigration(t *testing.T) {
	current, deprecated := currentSignerKey.PubKey(), deprecatedSignerKey.PubKey()
	owner, stranger := vtxoOwnerKey.PubKey(), strangerKey.PubKey()
	signersReplaced := []ReplacedKey{
		{Old: covenantKey(t, deprecated), New: covenantKey(t, current)},
		{Old: deprecated, New: current},
	}
	covenantHash := arkade.ArkadeScriptHash(covenantScript(t))

	t.Run("valid", func(t *testing.T) {
		for _, tt := range []struct {
			name     string
			tx       migrationTx
			replaced []ReplacedKey
			kept     []*btcec.PublicKey
		}{
			{
				name:     "signer keys replaced",
				tx:       migrationTx{},
				replaced: signersReplaced,
				kept:     []*btcec.PublicKey{owner, owner},
			},
			{
				name: "script hashes revealed",
				tx: migrationTx{
					revealedScriptHashes: [][]byte{arkade.ArkadeScriptHash([]byte{txscript.OP_TRUE})},
				},
				replaced: signersReplaced,
				kept:     []*btcec.PublicKey{owner, owner},
			},
			{
				name:     "signer keys replaced on a vtxo holding an asset",
				tx:       migrationTx{assetOutputs: map[uint16]uint64{0: vtxoAssetAmount}},
				replaced: signersReplaced,
				kept:     []*btcec.PublicKey{owner, owner},
			},
			{
				name: "every key replaced",
				tx: migrationTx{
					output: covenantVtxoScript(t, current, current, stranger, exitDelay),
				},
				replaced: []ReplacedKey{
					signersReplaced[0], {Old: owner, New: stranger}, {Old: owner, New: stranger},
					signersReplaced[1],
				},
			},
			{
				name:     "two vtxos migrated to their own outputs",
				tx:       migrationTx{extraInputs: 1, extraOutputs: 1},
				replaced: slices.Repeat(signersReplaced, 2),
				kept:     []*btcec.PublicKey{owner, owner, owner, owner},
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				tx := tt.tx.build(t)
				requests, migration, err := testService.EmulateOffchainTx(
					t.Context(), tx, OffchainData{},
				)
				require.NoError(t, err)
				require.Nil(t, requests)
				require.NotNil(t, migration)
				require.Equal(t, replacedHex(tt.replaced), replacedHex(migration.ReplacedKeys))
				require.Equal(t, xonlyHex(tt.kept), xonlyHex(migration.KeptKeys))
				inputs := 1 + tt.tx.extraInputs
				require.Equal(
					t, slices.Repeat(append(tt.tx.revealedScriptHashes, covenantHash), inputs),
					migration.ScriptHashes,
				)
				require.Len(t, migration.SignRequests, 2*inputs)
				for vin := range inputs {
					arkRequest := migration.SignRequests[2*vin]
					require.Same(t, tx.ArkTx, arkRequest.Packet)
					require.Equal(t, vin, arkRequest.InputIndex)
					checkpointRequest := migration.SignRequests[2*vin+1]
					require.Same(t, tx.Checkpoints[vin], checkpointRequest.Packet)
					require.Zero(t, checkpointRequest.InputIndex)
				}
				for _, request := range migration.SignRequests {
					require.Equal(t, covenantHash, request.ScriptHash)
					require.Equal(
						t, xonlyHex([]*btcec.PublicKey{covenantKey(t, deprecated)}),
						xonlyHex(request.ClosurePubKeys),
					)
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		migrated := covenantVtxoScript(t, current, current, owner, exitDelay)
		withoutOwner := covenantVtxoScript(t, current, current, owner, exitDelay)
		withoutOwner.Closures[2] = &arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{current}}

		for _, tt := range []struct {
			name          string
			tx            migrationTx
			errorContains string
		}{
			{
				name:          "output taptree not revealed",
				tx:            migrationTx{hidesOutputTapTree: true},
				errorContains: scriptExecutionError,
			},
			{
				name: "output taptree of another script",
				tx: migrationTx{
					revealedOutput: covenantVtxoScript(t, current, current, stranger, exitDelay),
				},
				errorContains: scriptExecutionError,
			},
			{
				name: "vtxo taptree of another script",
				tx: migrationTx{
					revealedVtxo: covenantVtxoScript(
						t, deprecated, deprecated, stranger, exitDelay,
					),
				},
				errorContains: scriptExecutionError,
			},
			{
				name:          "two vtxos migrated to one output",
				tx:            migrationTx{extraInputs: 1},
				errorContains: scriptExecutionError,
			},
			{
				name: "checkpoint not carrying the full amount of its vtxo",
				tx: migrationTx{
					extraInputs: 1, extraOutputs: 1, lastCheckpointBurn: 1,
				},
				errorContains: scriptExecutionError,
			},
			{
				name:          "output amount lower than the vtxo amount",
				tx:            migrationTx{burntAmount: 1},
				errorContains: scriptExecutionError,
			},
			{
				name: "collaborative leaf without a replaced key",
				tx: migrationTx{
					output: covenantVtxoScript(t, current, deprecated, owner, exitDelay),
				},
				errorContains: scriptExecutionError,
			},
			{
				name: "leaf changed besides its keys",
				tx: migrationTx{
					output: covenantVtxoScript(
						t, current, current, owner,
						arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 1024},
					),
				},
				errorContains: scriptExecutionError,
			},
			{
				name: "leaf removed",
				tx: migrationTx{
					output: &arkscript.TapscriptsVtxoScript{Closures: migrated.Closures[:2]},
				},
				errorContains: scriptExecutionError,
			},
			{
				name:          "key removed from a leaf",
				tx:            migrationTx{output: withoutOwner},
				errorContains: scriptExecutionError,
			},
			{
				name:          "asset issued",
				tx:            migrationTx{issuesAsset: true},
				errorContains: scriptExecutionError,
			},
			{
				name:          "asset burnt",
				tx:            migrationTx{assetOutputs: map[uint16]uint64{0: vtxoAssetAmount - 1}},
				errorContains: scriptExecutionError,
			},
			{
				name:          "asset sent to another output",
				tx:            migrationTx{assetOutputs: map[uint16]uint64{1: vtxoAssetAmount}},
				errorContains: scriptExecutionError,
			},
			{
				name: "asset sent to the output of another vtxo",
				tx: migrationTx{
					extraInputs: 1, extraOutputs: 1,
					assetOutputs: map[uint16]uint64{1: vtxoAssetAmount},
				},
				errorContains: scriptExecutionError,
			},
			{
				name: "asset reissued",
				tx: migrationTx{
					assetOutputs: map[uint16]uint64{0: vtxoAssetAmount, 1: 1},
				},
				errorContains: scriptExecutionError,
			},
			{
				name:          "emulation failing before the script execution",
				tx:            migrationTx{hidesPrevArkTx: true},
				errorContains: "missing prevout tx for input 0",
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				requests, migration, err := testService.EmulateOffchainTx(
					t.Context(), tt.tx.build(t), OffchainData{},
				)
				require.ErrorContains(t, err, tt.errorContains)
				require.Nil(t, requests)
				require.Nil(t, migration)
			})
		}
	})
}

func TestEmulateOnchainTxMigration(t *testing.T) {
	current, deprecated := currentSignerKey.PubKey(), deprecatedSignerKey.PubKey()
	owner := vtxoOwnerKey.PubKey()
	signersReplaced := []ReplacedKey{
		{Old: covenantKey(t, deprecated), New: covenantKey(t, current)},
		{Old: deprecated, New: current},
	}
	covenantHash := arkade.ArkadeScriptHash(covenantScript(t))

	t.Run("valid", func(t *testing.T) {
		for _, tt := range []struct {
			name string
			tx   migrationTx
		}{
			{
				name: "signer keys replaced",
				tx: migrationTx{
					revealedScriptHashes: [][]byte{arkade.ArkadeScriptHash([]byte{txscript.OP_TRUE})},
				},
			},
			{name: "fee paid by another input", tx: migrationTx{feeInputs: 1}},
			{
				name: "two utxos migrated to their own outputs",
				tx:   migrationTx{extraInputs: 1, extraOutputs: 1},
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				tx := tt.tx.buildOnchain(t)
				requests, migration, err := testService.EmulateOnchainTx(t.Context(), tx)
				require.NoError(t, err)
				require.Nil(t, requests)
				require.NotNil(t, migration)

				inputs := 1 + tt.tx.extraInputs
				require.Equal(
					t, replacedHex(slices.Repeat(signersReplaced, inputs)),
					replacedHex(migration.ReplacedKeys),
				)
				require.Equal(
					t, xonlyHex(slices.Repeat([]*btcec.PublicKey{owner, owner}, inputs)),
					xonlyHex(migration.KeptKeys),
				)
				require.Equal(
					t, slices.Repeat(append(tt.tx.revealedScriptHashes, covenantHash), inputs),
					migration.ScriptHashes,
				)
				require.Len(t, migration.SignRequests, inputs)
				for vin, request := range migration.SignRequests {
					require.Same(t, tx.Tx, request.Packet)
					require.Equal(t, vin, request.InputIndex)
					require.Equal(t, covenantHash, request.ScriptHash)
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, tt := range []struct {
			name string
			tx   migrationTx
		}{
			{name: "output taptree not revealed", tx: migrationTx{hidesOutputTapTree: true}},
			{
				name: "utxo taptree of another script",
				tx: migrationTx{
					revealedVtxo: covenantVtxoScript(
						t, deprecated, deprecated, strangerKey.PubKey(), exitDelay,
					),
				},
			},
			{name: "two utxos migrated to one output", tx: migrationTx{extraInputs: 1}},
			{name: "output amount lower than the utxo amount", tx: migrationTx{burntAmount: 1}},
			{
				name: "utxo migrated next to one spent by its covenant",
				tx:   migrationTx{satisfiedInputs: 1},
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				requests, migration, err := testService.EmulateOnchainTx(
					t.Context(), tt.tx.buildOnchain(t),
				)
				require.ErrorContains(t, err, scriptExecutionError)
				require.Nil(t, requests)
				require.Nil(t, migration)
			})
		}
	})
}

func (m migrationTx) build(t *testing.T) OffchainTx {
	current, deprecated := currentSignerKey.PubKey(), deprecatedSignerKey.PubKey()
	owner := vtxoOwnerKey.PubKey()

	vtxoScript := covenantVtxoScript(t, deprecated, deprecated, owner, exitDelay)
	vtxoPkScript := p2trScript(t, vtxoScript)
	revealedVtxo := vtxoScript
	if m.revealedVtxo != nil {
		revealedVtxo = m.revealedVtxo
	}
	output := covenantVtxoScript(t, current, current, owner, exitDelay)
	if m.output != nil {
		output = m.output
	}
	revealedOutput := output
	if m.revealedOutput != nil {
		revealedOutput = m.revealedOutput
	}
	checkpointScript := &arkscript.TapscriptsVtxoScript{Closures: []arkscript.Closure{
		vtxoScript.Closures[0],
		&arkscript.CSVMultisigClosure{
			MultisigClosure: arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{current}},
			Locktime:        exitDelay,
		},
	}}

	inputs := 1 + m.extraInputs
	prevArkTx := wire.NewMsgTx(3)
	prevArkTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	for range inputs {
		prevArkTx.AddTxOut(wire.NewTxOut(covenantVtxoAmount, vtxoPkScript))
	}

	checkpoints := make([]*psbt.Packet, 0, inputs)
	checkpointOutpoints := make([]*wire.OutPoint, 0, inputs)
	sequences := make([]uint32, 0, inputs)
	entries := make([]arkade.EmulatorEntry, 0, inputs)
	for vout := range inputs {
		checkpointAmount := covenantVtxoAmount
		if vout == inputs-1 {
			checkpointAmount -= m.lastCheckpointBurn
		}
		checkpoint, err := psbt.New(
			[]*wire.OutPoint{{Hash: prevArkTx.TxHash(), Index: uint32(vout)}},
			[]*wire.TxOut{
				wire.NewTxOut(checkpointAmount, p2trScript(t, checkpointScript)),
				txutils.AnchorOutput(),
			},
			3, 0, []uint32{wire.MaxTxInSequenceNum},
		)
		require.NoError(t, err)
		checkpoint.Inputs[0].WitnessUtxo = prevArkTx.TxOut[vout]
		checkpoint.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{
			covenantLeaf(t, vtxoScript),
		}
		require.NoError(t, txutils.SetArkPsbtField(
			checkpoint, 0, txutils.VtxoTaprootTreeField, tapTree(t, revealedVtxo),
		))

		checkpoints = append(checkpoints, encodeDecodePSBT(t, checkpoint))
		checkpointOutpoints = append(
			checkpointOutpoints, &wire.OutPoint{Hash: checkpoint.UnsignedTx.TxHash()},
		)
		sequences = append(sequences, wire.MaxTxInSequenceNum)
		entries = append(
			entries, arkade.EmulatorEntry{Vin: uint16(vout), Script: covenantScript(t)},
		)
	}

	packet, err := arkade.NewPacket(entries...)
	require.NoError(t, err)
	packets := []extension.Packet{packet}
	if m.issuesAsset {
		issuance, err := asset.NewAssetGroup(
			nil, nil, nil,
			[]asset.AssetOutput{{Type: asset.AssetOutputTypeLocal, Vout: 0, Amount: 1}}, nil,
		)
		require.NoError(t, err)
		packets = append(packets, asset.Packet{*issuance})
	}
	if len(m.assetOutputs) > 0 {
		outputs := make([]asset.AssetOutput, 0, len(m.assetOutputs))
		for _, vout := range slices.Sorted(maps.Keys(m.assetOutputs)) {
			outputs = append(outputs, asset.AssetOutput{
				Type: asset.AssetOutputTypeLocal, Vout: vout, Amount: m.assetOutputs[vout],
			})
		}
		transfer, err := asset.NewAssetGroup(
			&asset.AssetId{Txid: prevArkTx.TxHash()}, nil,
			[]asset.AssetInput{{Type: asset.AssetInputTypeLocal, Amount: vtxoAssetAmount}},
			outputs, nil,
		)
		require.NoError(t, err)
		packets = append(packets, asset.Packet{*transfer})
	}
	ext, err := extension.NewExtensionFromPackets(packets...)
	require.NoError(t, err)
	extensionOutput, err := ext.TxOut()
	require.NoError(t, err)

	migrated := wire.NewTxOut(covenantVtxoAmount-m.burntAmount, p2trScript(t, output))
	arkTx, err := psbt.New(
		checkpointOutpoints,
		append(
			slices.Repeat([]*wire.TxOut{migrated}, 1+m.extraOutputs),
			extensionOutput, txutils.AnchorOutput(),
		),
		3, 0, sequences,
	)
	require.NoError(t, err)
	for i, checkpoint := range checkpoints {
		arkTx.Inputs[i].WitnessUtxo = checkpoint.UnsignedTx.TxOut[0]
		arkTx.Inputs[i].TaprootLeafScript = []*psbt.TaprootTapLeafScript{
			covenantLeaf(t, checkpointScript),
		}
		if !m.hidesPrevArkTx {
			require.NoError(t, txutils.SetArkPsbtField(
				arkTx, i, arkade.PrevArkTxField, *prevArkTx,
			))
		}
		if len(m.revealedScriptHashes) > 0 {
			require.NoError(t, txutils.SetArkPsbtField(
				arkTx, i, txutils.ArkadeTweakField, m.revealedScriptHashes,
			))
		}
	}
	if !m.hidesOutputTapTree {
		for vout := range 1 + m.extraOutputs {
			arkTx.Outputs[vout].TaprootTapTree, err = tapTree(t, revealedOutput).Encode()
			require.NoError(t, err)
		}
	}

	return OffchainTx{ArkTx: encodeDecodePSBT(t, arkTx), Checkpoints: checkpoints}
}

func (m migrationTx) buildOnchain(t *testing.T) OnchainTx {
	current, deprecated := currentSignerKey.PubKey(), deprecatedSignerKey.PubKey()
	owner := vtxoOwnerKey.PubKey()

	utxoScript := covenantVtxoScript(t, deprecated, deprecated, owner, exitDelay)
	output := covenantVtxoScript(t, current, current, owner, exitDelay)
	covenantInputs := slices.Concat(
		slices.Repeat([]*arkscript.TapscriptsVtxoScript{output}, m.satisfiedInputs),
		slices.Repeat([]*arkscript.TapscriptsVtxoScript{utxoScript}, 1+m.extraInputs),
	)

	fundingTx := wire.NewMsgTx(2)
	fundingTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	for _, script := range covenantInputs {
		fundingTx.AddTxOut(wire.NewTxOut(covenantVtxoAmount, p2trScript(t, script)))
	}
	feeScript := p2trScript(t, arkscript.NewDefaultVtxoScript(owner, current, exitDelay))
	for range m.feeInputs {
		fundingTx.AddTxOut(wire.NewTxOut(1_000, feeScript))
	}

	outpoints := make([]*wire.OutPoint, 0, len(fundingTx.TxOut))
	sequences := make([]uint32, 0, len(fundingTx.TxOut))
	for vout := range fundingTx.TxOut {
		outpoints = append(outpoints, &wire.OutPoint{Hash: fundingTx.TxHash(), Index: uint32(vout)})
		sequences = append(sequences, wire.MaxTxInSequenceNum)
	}
	entries := make([]arkade.EmulatorEntry, 0, len(covenantInputs))
	for vin := range covenantInputs {
		entries = append(
			entries, arkade.EmulatorEntry{Vin: uint16(vin), Script: covenantScript(t)},
		)
	}
	packet, err := arkade.NewPacket(entries...)
	require.NoError(t, err)
	ext, err := extension.NewExtensionFromPackets(packet)
	require.NoError(t, err)
	extensionOutput, err := ext.TxOut()
	require.NoError(t, err)

	migrated := wire.NewTxOut(covenantVtxoAmount-m.burntAmount, p2trScript(t, output))
	tx, err := psbt.New(
		outpoints,
		append(slices.Repeat([]*wire.TxOut{migrated}, 1+m.extraOutputs), extensionOutput),
		2, 0, sequences,
	)
	require.NoError(t, err)
	for vin := range tx.Inputs {
		tx.Inputs[vin].WitnessUtxo = fundingTx.TxOut[vin]
		require.NoError(t, txutils.SetArkPsbtField(tx, vin, arkade.PrevoutTxField, *fundingTx))
	}
	for vin, script := range covenantInputs {
		revealedUtxo := script
		if m.revealedVtxo != nil {
			revealedUtxo = m.revealedVtxo
		}
		tx.Inputs[vin].TaprootLeafScript = []*psbt.TaprootTapLeafScript{covenantLeaf(t, script)}
		require.NoError(t, txutils.SetArkPsbtField(
			tx, vin, txutils.VtxoTaprootTreeField, tapTree(t, revealedUtxo),
		))
		if len(m.revealedScriptHashes) > 0 {
			require.NoError(t, txutils.SetArkPsbtField(
				tx, vin, txutils.ArkadeTweakField, m.revealedScriptHashes,
			))
		}
	}
	if !m.hidesOutputTapTree {
		for vout := range 1 + m.extraOutputs {
			tx.Outputs[vout].TaprootTapTree, err = tapTree(t, output).Encode()
			require.NoError(t, err)
		}
	}

	return OnchainTx{Tx: encodeDecodePSBT(t, tx)}
}

func covenantScript(t *testing.T) []byte {
	covenant, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_0).AddOp(arkade.OP_INSPECTOUTPUTSCRIPTPUBKEY).AddOp(txscript.OP_DROP).
		AddOp(arkade.OP_PUSHCURRENTINPUTINDEX).AddOp(arkade.OP_INSPECTINPUTSCRIPTPUBKEY).
		AddOp(txscript.OP_DROP).AddOp(txscript.OP_EQUAL).Script()
	require.NoError(t, err)
	return covenant
}

func covenantKey(t *testing.T, signer *btcec.PublicKey) *btcec.PublicKey {
	return arkade.ComputeArkadeScriptPublicKey(signer, arkade.ArkadeScriptHash(covenantScript(t)))
}

func covenantVtxoScript(
	t *testing.T, covenantSigner, collaborativeSigner, owner *btcec.PublicKey,
	delay arklib.RelativeLocktime,
) *arkscript.TapscriptsVtxoScript {
	return &arkscript.TapscriptsVtxoScript{Closures: append(
		[]arkscript.Closure{&arkscript.MultisigClosure{
			PubKeys: []*btcec.PublicKey{covenantKey(t, covenantSigner)},
		}},
		arkscript.NewDefaultVtxoScript(owner, collaborativeSigner, delay).Closures...,
	)}
}

func covenantLeaf(
	t *testing.T, vtxoScript *arkscript.TapscriptsVtxoScript,
) *psbt.TaprootTapLeafScript {
	leaf, err := vtxoScript.Closures[0].Script()
	require.NoError(t, err)
	_, tree, err := vtxoScript.TapTree()
	require.NoError(t, err)
	proof, err := tree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(leaf).TapHash())
	require.NoError(t, err)
	return &psbt.TaprootTapLeafScript{
		ControlBlock: proof.ControlBlock, Script: proof.Script,
		LeafVersion: txscript.BaseLeafVersion,
	}
}

func p2trScript(t *testing.T, vtxoScript *arkscript.TapscriptsVtxoScript) []byte {
	tapKey, _, err := vtxoScript.TapTree()
	require.NoError(t, err)
	pkScript, err := arkscript.P2TRScript(tapKey)
	require.NoError(t, err)
	return pkScript
}

func tapTree(t *testing.T, vtxoScript *arkscript.TapscriptsVtxoScript) txutils.TapTree {
	tapscripts, err := vtxoScript.Encode()
	require.NoError(t, err)
	return tapscripts
}

func replacedHex(keys []ReplacedKey) [][]string {
	var out [][]string
	for _, key := range keys {
		out = append(out, xonlyHex([]*btcec.PublicKey{key.Old, key.New}))
	}
	return out
}

func encodeDecodePSBT(t *testing.T, ptx *psbt.Packet) *psbt.Packet {
	b64, err := ptx.B64Encode()
	require.NoError(t, err)
	return decodePSBT(t, b64)
}

func testPrivateKey(b byte) *btcec.PrivateKey {
	prv, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return prv
}
