package application

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	arkscript "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

func TestFinalizerAccumulatorFlow(t *testing.T) {
	thisSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	aliceSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	bobSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	arkdSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	arkadeScriptBytes := []byte{txscript.OP_TRUE}
	tweakedThisSigner := arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes))

	newScript := func(t *testing.T, closurePubKeys ...*btcec.PublicKey) *arkade.ArkadeScript {
		t.Helper()

		closure := arkscript.MultisigClosure{PubKeys: closurePubKeys}
		vtxoScript := arkscript.TapscriptsVtxoScript{
			Closures: []arkscript.Closure{&closure},
		}

		tapKey, tapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		tapscript, err := closure.Script()
		require.NoError(t, err)

		merkleProof, err := tapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(tapscript).TapHash())
		require.NoError(t, err)

		pkScript, err := arkscript.P2TRScript(tapKey)
		require.NoError(t, err)

		tx := wire.NewMsgTx(2)
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{1}, Index: 0}})
		tx.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: pkScript})

		ptx, err := psbt.NewFromUnsignedTx(tx)
		require.NoError(t, err)

		ptx.Inputs[0].WitnessUtxo = &wire.TxOut{Value: 2_000, PkScript: pkScript}
		ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		}}

		packet, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: 0, Script: arkadeScriptBytes})
		require.NoError(t, err)

		ext := extension.Extension{packet}
		txOut, err := ext.TxOut()
		require.NoError(t, err)
		ptx.UnsignedTx.AddTxOut(txOut)
		ptx.Outputs = append(ptx.Outputs, psbt.POutput{})

		emulatorPacket, err := arkade.FindEmulatorPacket(ptx.UnsignedTx)
		require.NoError(t, err)
		require.Len(t, emulatorPacket, 1)

		script, err := arkade.ReadArkadeScript(ptx, thisSigner.PubKey(), emulatorPacket[0])
		require.NoError(t, err)
		return script
	}

	validCases := []struct {
		name        string
		closures    [][]*btcec.PublicKey
		isFinalizer bool
	}{
		{
			// no owned inputs
			name:        "no owned inputs",
			closures:    nil,
			isFinalizer: false,
		},
		{
			// [this, arkd]
			name: "single finalizer input",
			closures: [][]*btcec.PublicKey{{
				tweakedThisSigner,
				arkdSigner.PubKey(),
			}},
			isFinalizer: true,
		},
		{
			// [this, bob, arkd]
			name: "single non-finalizer input",
			closures: [][]*btcec.PublicKey{{
				tweakedThisSigner,
				bobSigner.PubKey(),
				arkdSigner.PubKey(),
			}},
			isFinalizer: false,
		},
		{
			// vin 0: [this, arkd]
			// vin 1: [alice, this, arkd]
			name: "two finalizer inputs",
			closures: [][]*btcec.PublicKey{
				{
					tweakedThisSigner,
					arkdSigner.PubKey(),
				},
				{
					aliceSigner.PubKey(),
					tweakedThisSigner,
					arkdSigner.PubKey(),
				},
			},
			isFinalizer: true,
		},
		{
			// vin 0: [this, bob, arkd]
			// vin 1: [this, alice, arkd]
			name: "two non-finalizer inputs",
			closures: [][]*btcec.PublicKey{
				{
					tweakedThisSigner,
					bobSigner.PubKey(),
					arkdSigner.PubKey(),
				},
				{
					tweakedThisSigner,
					aliceSigner.PubKey(),
					arkdSigner.PubKey(),
				},
			},
			isFinalizer: false,
		},
	}

	invalidCases := []struct {
		name     string
		closures [][]*btcec.PublicKey
		wantErr  string
	}{
		{
			// vin 0: [this, bob, arkd]
			// vin 1: [alice, this, arkd]
			name: "mixed false then true",
			closures: [][]*btcec.PublicKey{
				{
					tweakedThisSigner,
					bobSigner.PubKey(),
					arkdSigner.PubKey(),
				},
				{
					aliceSigner.PubKey(),
					tweakedThisSigner,
					arkdSigner.PubKey(),
				},
			},
			wantErr: "different finalizer",
		},
		{
			// vin 0: [this, arkd]
			// vin 1: [this, bob, arkd]
			name: "mixed true then false",
			closures: [][]*btcec.PublicKey{
				{
					tweakedThisSigner,
					arkdSigner.PubKey(),
				},
				{
					tweakedThisSigner,
					bobSigner.PubKey(),
					arkdSigner.PubKey(),
				},
			},
			wantErr: "different finalizer",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			acc := newFinalizerAccumulator(arkdSigner.PubKey())
			for vin, closure := range tc.closures {
				err := acc.checkScript(uint16(vin), newScript(t, closure...))
				require.NoError(t, err)
			}

			got, err := acc.isFinalizer()
			require.NoError(t, err)
			require.Equal(t, tc.isFinalizer, got)
		})
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			acc := newFinalizerAccumulator(arkdSigner.PubKey())
			for vin, closure := range tc.closures {
				err := acc.checkScript(uint16(vin), newScript(t, closure...))
				require.NoError(t, err)
			}

			got, err := acc.isFinalizer()
			require.ErrorContains(t, err, tc.wantErr)
			require.False(t, got)
		})
	}
}

func TestVerifyCheckpointSignatures(t *testing.T) {
	thisSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	aliceSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	arkdSigner, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	arkadeScriptBytes := []byte{txscript.OP_TRUE}
	tweakedThisSigner := arkade.ComputeArkadeScriptPrivateKey(thisSigner, arkade.ArkadeScriptHash(arkadeScriptBytes))
	type checkpointSetup struct {
		packet     *psbt.Packet
		leaf       txscript.TapLeaf
		cbBytes    []byte
		thisKey    *btcec.PrivateKey
		aliceKey   *btcec.PrivateKey
		arkdPubKey *btcec.PublicKey
	}
	newCheckpoint := func(t *testing.T, closurePubKeys ...*btcec.PublicKey) checkpointSetup {
		t.Helper()
		vtxoScript := arkscript.TapscriptsVtxoScript{
			Closures: []arkscript.Closure{&arkscript.MultisigClosure{PubKeys: closurePubKeys}},
		}
		tapKey, tapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)
		closure := vtxoScript.ForfeitClosures()[0]
		tapscript, err := closure.Script()
		require.NoError(t, err)
		leaf := txscript.NewBaseTapLeaf(tapscript)
		merkleProof, err := tapTree.GetTaprootMerkleProof(leaf.TapHash())
		require.NoError(t, err)
		pkScript, err := arkscript.P2TRScript(tapKey)
		require.NoError(t, err)
		tx := wire.NewMsgTx(2)
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{1}, Index: 0}})
		tx.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: pkScript})
		ptx, err := psbt.NewFromUnsignedTx(tx)
		require.NoError(t, err)
		ptx.Inputs[0].WitnessUtxo = &wire.TxOut{Value: 2_000, PkScript: pkScript}
		ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		}}
		return checkpointSetup{
			packet:     ptx,
			leaf:       leaf,
			cbBytes:    merkleProof.ControlBlock,
			thisKey:    thisSigner,
			aliceKey:   aliceSigner,
			arkdPubKey: arkdSigner.PubKey(),
		}
	}
	makeSig := func(t *testing.T, signerKey *btcec.PrivateKey, ptx *psbt.Packet, leaf txscript.TapLeaf) *psbt.TaprootScriptSpendSig {
		t.Helper()
		prevoutFetcher, err := computePrevoutFetcher(ptx)
		require.NoError(t, err)
		txSigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, prevoutFetcher)
		sig, err := txscript.RawTxInTapscriptSignature(
			ptx.UnsignedTx,
			txSigHashes,
			0,
			ptx.Inputs[0].WitnessUtxo.Value,
			ptx.Inputs[0].WitnessUtxo.PkScript,
			leaf,
			txscript.SigHashDefault,
			signerKey,
		)
		require.NoError(t, err)
		leafHash := leaf.TapHash()
		return &psbt.TaprootScriptSpendSig{
			XOnlyPubKey: schnorr.SerializePubKey(signerKey.PubKey()),
			LeafHash:    leafHash[:],
			Signature:   sig[:64],
			SigHash:     txscript.SigHashDefault,
		}
	}
	t.Run("valid", func(t *testing.T) {
		t.Run("all non-arkd signers present in two of two closure", func(t *testing.T) {
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{
				makeSig(t, tweakedThisSigner, setup.packet, setup.leaf),
			}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.NoError(t, err)
		})
		t.Run("all non-arkd signers present in three key closure", func(t *testing.T) {
			tweakedThis := arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes))
			setup := newCheckpoint(t,
				aliceSigner.PubKey(),
				tweakedThis,
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{
				makeSig(t, aliceSigner, setup.packet, setup.leaf),
				makeSig(t, tweakedThisSigner, setup.packet, setup.leaf),
			}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.NoError(t, err)
		})
	})
	t.Run("invalid", func(t *testing.T) {
		t.Run("input without taproot leaf script is rejected", func(t *testing.T) {
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].TaprootLeafScript = nil
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.ErrorContains(t, err, "missing taproot leaf script")
		})
		t.Run("input with more than one taproot leaf script is rejected", func(t *testing.T) {
			// VerifyTapscriptSigs skips inputs without exactly one leaf script
			setup := newCheckpoint(t,
				aliceSigner.PubKey(),
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].TaprootLeafScript = append(
				setup.packet.Inputs[0].TaprootLeafScript, setup.packet.Inputs[0].TaprootLeafScript[0],
			)
			setup.packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{
				makeSig(t, tweakedThisSigner, setup.packet, setup.leaf),
			}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.ErrorContains(t, err, "missing taproot leaf script")
		})
		t.Run("input whose prevout is not taproot is rejected", func(t *testing.T) {
			// ark-lib rejects a taproot leaf script over a non-taproot prevout
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].WitnessUtxo = &wire.TxOut{
				Value: 2_000, PkScript: []byte{txscript.OP_TRUE},
			}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.ErrorContains(t, err, "non-taproot prevout")
		})
		t.Run("wrong parity bit in control block", func(t *testing.T) {
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			corrupted := append([]byte(nil), setup.cbBytes...)
			corrupted[0] ^= 0x01
			setup.packet.Inputs[0].TaprootLeafScript[0].ControlBlock = corrupted
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.Error(t, err)
		})
		t.Run("wrong x coordinate from tampered merkle path", func(t *testing.T) {
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			fakeNode := bytes.Repeat([]byte{1}, 32)
			corrupted := append(append([]byte(nil), setup.cbBytes...), fakeNode...)
			setup.packet.Inputs[0].TaprootLeafScript[0].ControlBlock = corrupted
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.Error(t, err)
		})
		t.Run("invalid signature", func(t *testing.T) {
			setup := newCheckpoint(t,
				arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes)),
				arkdSigner.PubKey(),
			)
			sig := makeSig(t, tweakedThisSigner, setup.packet, setup.leaf)
			sig.Signature[0] ^= 0xff
			setup.packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{sig}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.Error(t, err)
		})
		t.Run("missing non-arkd signature", func(t *testing.T) {
			tweakedThis := arkade.ComputeArkadeScriptPublicKey(thisSigner.PubKey(), arkade.ArkadeScriptHash(arkadeScriptBytes))
			setup := newCheckpoint(t,
				aliceSigner.PubKey(),
				tweakedThis,
				arkdSigner.PubKey(),
			)
			setup.packet.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{
				makeSig(t, aliceSigner, setup.packet, setup.leaf),
			}
			err := verifyNonArkdCheckpointSignatures([]*psbt.Packet{setup.packet}, setup.arkdPubKey)
			require.Error(t, err)
			require.ErrorContains(t, err, "missing signature")
		})
	})
}

func TestIsFinalizerRole(t *testing.T) {
	t.Run("last non-arkd signer", func(t *testing.T) {
		svc, tx, _ := newTestService(t, true)
		signed, err := signTx(t, svc, tx)
		require.NoError(t, err)

		ok, err := isFinalizerRole(signed.ArkTx, []int{0}, svc.signerPubKeys, svc.arkdPubKey)
		require.NoError(t, err)
		require.True(t, ok)
	})

	t.Run("another signer comes after us", func(t *testing.T) {
		svc, tx, _ := newTestService(t, false)
		signed, err := signTx(t, svc, tx)
		require.NoError(t, err)

		ok, err := isFinalizerRole(signed.ArkTx, []int{0}, svc.signerPubKeys, svc.arkdPubKey)
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("unsigned input not counted", func(t *testing.T) {
		svc, tx, _ := newTestService(t, true)

		ok, err := isFinalizerRole(tx.ArkTx, []int{0}, svc.signerPubKeys, svc.arkdPubKey)
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("signature present before the call not counted", func(t *testing.T) {
		svc, tx, _ := newTestService(t, true)
		in := &tx.ArkTx.Inputs[0]
		tweaked, err := arkade.ReadArkadeScript(tx.ArkTx, svc.signerPubKeys[0], arkade.EmulatorEntry{Vin: 0, Script: []byte{txscript.OP_TRUE}})
		require.NoError(t, err)
		in.TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{{
			XOnlyPubKey: schnorr.SerializePubKey(tweaked.PubKey()),
			Signature:   make([]byte, 64),
		}}

		ok, err := isFinalizerRole(tx.ArkTx, []int{len(in.TaprootScriptSpendSig)}, svc.signerPubKeys, svc.arkdPubKey)
		require.NoError(t, err)
		require.False(t, ok)
	})
}

func TestSubmitTx(t *testing.T) {
	t.Run("reject checkpoint with extra spend path", func(t *testing.T) {
		svc, tx, _ := newTestServiceWithCheckpoints(t, false, 1)
		checkpoint := tx.Checkpoints[0]
		otherKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		pkScript, leaf := testCheckpointSpend(t, testArkdCheckpointTapscript(t, otherKey.PubKey()), checkpoint.Inputs[0].TaprootLeafScript[0].Script)
		checkpoint.UnsignedTx.TxOut[0].PkScript = pkScript
		tx.ArkTx.UnsignedTx.TxIn[0].PreviousOutPoint.Hash = checkpoint.UnsignedTx.TxHash()
		tx.ArkTx.Inputs[0].WitnessUtxo = checkpoint.UnsignedTx.TxOut[0]
		tx.ArkTx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{leaf}
		_, err = svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "checkpoint vtxo output is not the arkd checkpoint script")
		var validationErr *ValidationError
		require.ErrorAs(t, err, &validationErr)
		require.Empty(t, checkpoint.Inputs[0].TaprootScriptSpendSig)
	})
	t.Run("not finalizer", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, false)

		out, err := svc.SubmitTx(t.Context(), tx)
		require.NoError(t, err)
		require.Equal(t, tx.ArkTx.UnsignedTx.TxHash(), out.ArkTx.UnsignedTx.TxHash())
		require.NotEmpty(t, out.ArkTx.Inputs[0].TaprootScriptSpendSig)
		require.Zero(t, arkd.submitCalls)
		require.Zero(t, arkd.finalizeCalls)
	})

	t.Run("finalizer", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)

		// arkd's checkpoints carry an extra signature to detect the merge
		arkdSig := &psbt.TaprootScriptSpendSig{
			XOnlyPubKey: bytes.Repeat([]byte{0xab}, 32),
			LeafHash:    bytes.Repeat([]byte{0xcd}, 32),
			Signature:   bytes.Repeat([]byte{0xee}, 64),
		}
		for _, cp := range tx.Checkpoints {
			arkdCp, err := psbt.NewFromUnsignedTx(cp.UnsignedTx)
			require.NoError(t, err)
			arkdCp.Inputs[0].WitnessUtxo = cp.Inputs[0].WitnessUtxo
			arkdCp.Inputs[0].TaprootLeafScript = cp.Inputs[0].TaprootLeafScript
			arkdCp.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{arkdSig}
			arkd.arkdCheckpoints = append(arkd.arkdCheckpoints, encodePacket(t, arkdCp))
		}

		out, err := svc.SubmitTx(t.Context(), tx)
		require.NoError(t, err)

		require.Equal(t, 1, arkd.submitCalls)
		require.Equal(t, 1, arkd.finalizeCalls)

		require.Equal(t, tx.ArkTx.UnsignedTx.TxHash(), out.ArkTx.UnsignedTx.TxHash())
		require.Equal(t, []string{tx.ArkTx.UnsignedTx.TxID()}, arkd.finalizeTxids)

		mergedSigs := out.Checkpoints[0].Inputs[0].TaprootScriptSpendSig
		require.GreaterOrEqual(t, len(mergedSigs), 2)
		require.True(t, hasSignature(mergedSigs, arkdSig.Signature), "arkd signature must be merged in")

		require.Len(t, arkd.submitCheckpoints, len(tx.Checkpoints))
		submitted, err := psbt.NewFromRawBytes(strings.NewReader(arkd.submitCheckpoints[0]), true)
		require.NoError(t, err)
		require.False(t, hasSignature(submitted.Inputs[0].TaprootScriptSpendSig, arkdSig.Signature))

		require.Len(t, arkd.finalizePayloads, 1)
		finalized, err := psbt.NewFromRawBytes(strings.NewReader(arkd.finalizePayloads[0][0]), true)
		require.NoError(t, err)
		require.True(t,
			hasSignature(finalized.Inputs[0].TaprootScriptSpendSig, arkdSig.Signature),
			"FinalizeTx must receive the merged checkpoints",
		)
	})

	t.Run("arkd finalized on submit", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)
		arkd.countersign = testArkdCountersig()
		arkd.echoSigs = []bool{true}

		out, err := svc.SubmitTx(t.Context(), tx)
		require.NoError(t, err)

		require.Equal(t, 1, arkd.submitCalls)
		require.Zero(t, arkd.finalizeCalls)

		require.Equal(t, tx.ArkTx.UnsignedTx.TxHash(), out.ArkTx.UnsignedTx.TxHash())
		require.True(t,
			hasSignature(out.Checkpoints[0].Inputs[0].TaprootScriptSpendSig, arkd.countersign.Signature),
			"arkd signature must be merged in",
		)
		requireRedecodable(t, out.Checkpoints)
	})

	t.Run("arkd finalized only one checkpoint on submit", func(t *testing.T) {
		svc, tx, arkd := newTestServiceWithCheckpoints(t, true, 2)
		arkd.countersign = testArkdCountersig()
		arkd.echoSigs = []bool{true, false}

		out, err := svc.SubmitTx(t.Context(), tx)
		require.NoError(t, err)

		require.Equal(t, 1, arkd.finalizeCalls)
		require.Len(t, arkd.finalizePayloads[0], 2)
		for i, encoded := range arkd.finalizePayloads[0] {
			finalized, err := psbt.NewFromRawBytes(strings.NewReader(encoded), true)
			require.NoErrorf(t, err, "finalized checkpoint %d", i)
			require.True(t,
				hasSignature(finalized.Inputs[0].TaprootScriptSpendSig, arkd.countersign.Signature),
				"FinalizeTx must receive the merged checkpoint %d", i,
			)
		}
		requireRedecodable(t, out.Checkpoints)
	})

	t.Run("submit error", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)
		arkd.submitErr = fmt.Errorf("arkd rejected tx")

		out, err := svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "failed to submit tx on arkd")
		require.ErrorContains(t, err, "arkd rejected tx")
		var validationErr *ValidationError
		require.False(t, errors.As(err, &validationErr), "backend errors must not be exposed as request validation")
		require.Nil(t, out)
		require.Equal(t, 1, arkd.submitCalls)
		require.Zero(t, arkd.finalizeCalls)
		require.Len(t, tx.Checkpoints[0].Inputs[0].TaprootScriptSpendSig, 1)
	})

	t.Run("arkd returns unknown checkpoint txid", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)
		arkd.arkdCheckpoints = []string{encodePacket(t, unrelatedPacket(t))}

		out, err := svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "arkd returned no checkpoint for txid")
		require.Nil(t, out)
		require.Zero(t, arkd.finalizeCalls)
	})

	// arkd only countersigns what we submitted, so a different transaction in
	// its response is never the one the arkade script was executed against
	t.Run("arkd returns a different ark tx", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)
		arkd.finalArkTx = encodePacket(t, unrelatedPacket(t))

		out, err := svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "arkd returned ark tx")
		require.Nil(t, out)
		require.Zero(t, arkd.finalizeCalls)
	})

	t.Run("arkd returns a different txid", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)
		arkd.arkTxid = unrelatedPacket(t).UnsignedTx.TxID()

		out, err := svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "arkd returned txid")
		require.Nil(t, out)
		require.Zero(t, arkd.finalizeCalls)
	})

	t.Run("arkd returns checkpoint without inputs", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)

		// same txid as the submitted checkpoint but stripped of psbt inputs
		empty, err := psbt.NewFromUnsignedTx(tx.Checkpoints[0].UnsignedTx.Copy())
		require.NoError(t, err)
		empty.Inputs = nil
		arkd.finalArkTx = encodePacket(t, tx.ArkTx)
		arkd.arkdCheckpoints = []string{encodePacket(t, empty)}

		require.NotPanics(t, func() {
			_, err := svc.SubmitTx(t.Context(), tx)
			require.ErrorContains(t, err, "checkpoint")
		})
		require.Zero(t, arkd.finalizeCalls)
	})

	t.Run("verifies checkpoint signatures before submitting", func(t *testing.T) {
		svc, tx, arkd := newTestService(t, true)

		// garbage signature for the tweaked emulator key
		in := &tx.Checkpoints[0].Inputs[0]
		leaf := in.TaprootLeafScript[0]
		leafHash := txscript.NewTapLeaf(leaf.LeafVersion, leaf.Script).TapHash()
		in.TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{{
			XOnlyPubKey: leaf.Script[1:33],
			LeafHash:    leafHash[:],
			Signature:   make([]byte, 64),
			SigHash:     txscript.SigHashDefault,
		}}

		out, err := svc.SubmitTx(t.Context(), tx)
		require.ErrorContains(t, err, "failed to verify non-arkd signatures on checkpoints")
		var validationErr *ValidationError
		require.ErrorAs(t, err, &validationErr)
		require.Nil(t, out)
		require.Zero(t, arkd.submitCalls)
	})
}

func TestRetryFinalize(t *testing.T) {
	originalCfg := finalizeRetryConfig
	finalizeRetryConfig.MinAttempts = 3
	finalizeRetryConfig.InitialDelay = 10 * time.Millisecond
	finalizeRetryConfig.Jitter = 0
	finalizeRetryConfig.Multiplier = 1
	t.Cleanup(func() {
		finalizeRetryConfig = originalCfg
	})

	t.Run("success after retries", func(t *testing.T) {
		arkd := &fakeArkd{finalizeErrs: []error{fmt.Errorf("retry 1"), fmt.Errorf("retry 2"), nil}}
		svc := &service{arkd: arkd}
		err := svc.retryFinalize(t.Context(), "txid-123", []string{"checkpoint-a", "checkpoint-b"})
		require.NoError(t, err)
		require.Equal(t, 3, arkd.finalizeCalls)
		require.Equal(t, []string{"txid-123", "txid-123", "txid-123"}, arkd.finalizeTxids)
		require.Equal(t, [][]string{
			{"checkpoint-a", "checkpoint-b"},
			{"checkpoint-a", "checkpoint-b"},
			{"checkpoint-a", "checkpoint-b"},
		}, arkd.finalizePayloads)
	})

	t.Run("exhausts minimum retries", func(t *testing.T) {
		arkd := &fakeArkd{finalizeErrs: []error{
			fmt.Errorf("retry 1"), fmt.Errorf("retry 2"), fmt.Errorf("retry 3"), fmt.Errorf("retry 4"),
		}}
		svc := &service{arkd: arkd}
		ctx, cancel := context.WithCancel(t.Context())
		// simulates client hangup
		cancel()
		err := svc.retryFinalize(ctx, "txid-123", []string{"checkpoint-a"})
		require.ErrorContains(t, err, "context canceled")
		require.Equal(t, 3, arkd.finalizeCalls)
	})
}

// TestSubmitFinalizationRejectsUnknownCommitmentTx proves the signer is never
// reached when the commitment tx is not known to the arkd indexer.
func TestSubmitFinalizationRejectsUnknownCommitmentTx(t *testing.T) {
	originalCfg := indexerRetryConfig
	indexerRetryConfig = retryConfig{
		MinAttempts:  1,
		MaxAttempts:  2,
		InitialDelay: time.Millisecond,
		MaxDelay:     time.Millisecond,
		Multiplier:   1,
	}
	t.Cleanup(func() { indexerRetryConfig = originalCfg })

	commitmentTx, err := psbt.NewFromUnsignedTx(wire.NewMsgTx(2))
	require.NoError(t, err)

	// nil Service: reaching the signer would panic
	idx := &testIndexer{commitmentTxErr: fmt.Errorf("batch not found")}
	svc := &service{indexer: idx}
	_, err = svc.SubmitFinalization(t.Context(), emulator.BatchFinalization{CommitmentTx: commitmentTx}, nil)
	require.ErrorContains(t, err, "not known to arkd indexer")
	require.Equal(t, 2, idx.commitmentCalls)

	_, err = svc.SubmitFinalization(t.Context(), emulator.BatchFinalization{}, nil)
	require.ErrorContains(t, err, "commitment tx is required")
}

func TestIndexerRetryRespectsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	err := retryWithBackoff(ctx, indexerRetryConfig, func() error {
		calls++
		return fmt.Errorf("unavailable")
	}, nil)
	require.ErrorContains(t, err, "context canceled")
	require.Equal(t, 1, calls)
}

func TestFetchOffchainData(t *testing.T) {
	originalCfg := indexerRetryConfig
	indexerRetryConfig = retryConfig{
		MinAttempts:  1,
		MaxAttempts:  2,
		InitialDelay: time.Millisecond,
		MaxDelay:     time.Millisecond,
		Multiplier:   1,
	}
	t.Cleanup(func() { indexerRetryConfig = originalCfg })

	outpoint := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 2}
	expiresAt := time.Unix(1_700_000_000, 0)
	idx := &testIndexer{
		vtxos: []clientlib.Vtxo{
			{Outpoint: clientlib.Outpoint{Txid: outpoint.Hash.String(), VOut: 2}, ExpiresAt: expiresAt},
		},
		vtxosErrs: []error{fmt.Errorf("unavailable")},
	}
	svc := &service{indexer: idx}

	data, err := svc.fetchOffchainData(t.Context(), []wire.OutPoint{outpoint})
	require.NoError(t, err)
	require.Equal(t, map[wire.OutPoint]int64{outpoint: expiresAt.Unix()}, data.VtxoExpiries)
	require.Equal(t, 2, idx.vtxosCalls)

	idx.vtxosErrs = []error{fmt.Errorf("unavailable"), fmt.Errorf("unavailable")}
	_, err = svc.fetchOffchainData(t.Context(), []wire.OutPoint{outpoint})
	require.ErrorContains(t, err, "failed to fetch vtxos")

	// no PUSHEXPIRY input: the indexer is not queried
	svc.indexer = nil
	data, err = svc.fetchOffchainData(t.Context(), nil)
	require.NoError(t, err)
	require.Nil(t, data.VtxoExpiries)
}

func TestClose(t *testing.T) {
	signerKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	idx := &testIndexer{}
	lib := emulator.New(arkade.DefaultComputeLimits())
	arkd := &fakeArkd{}
	svc := &service{emulator: lib, signer: signer{signerKey}, arkd: arkd, indexer: idx}

	svc.Close()
	require.Equal(t, 1, idx.closeCalls)
	require.Equal(t, 1, arkd.closeCalls)
}

// newTestService returns a service and an OP_TRUE OffchainTx. lastSigner makes
// the emulator the last non-arkd signer; otherwise alice follows it.
func newTestService(t *testing.T, lastSigner bool) (*service, emulator.OffchainTx, *fakeArkd) {
	t.Helper()

	return newTestServiceWithCheckpoints(t, lastSigner, 1)
}

func newTestServiceWithCheckpoints(
	t *testing.T, lastSigner bool, nCheckpoints int,
) (*service, emulator.OffchainTx, *fakeArkd) {
	t.Helper()

	emulatorKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	aliceKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	arkdKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	arkadeScriptBytes := []byte{txscript.OP_TRUE}
	scriptHash := arkade.ArkadeScriptHash(arkadeScriptBytes)
	tweakedEmulatorPub := arkade.ComputeArkadeScriptPublicKey(emulatorKey.PubKey(), scriptHash)

	pubKeys := []*btcec.PublicKey{tweakedEmulatorPub, arkdKey.PubKey()}
	if !lastSigner {
		pubKeys = []*btcec.PublicKey{tweakedEmulatorPub, aliceKey.PubKey(), arkdKey.PubKey()}
	}
	closure := arkscript.MultisigClosure{PubKeys: pubKeys}

	vtxoScript := arkscript.TapscriptsVtxoScript{Closures: []arkscript.Closure{&closure}}
	vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
	require.NoError(t, err)

	forfeitScript, err := vtxoScript.ForfeitClosures()[0].Script()
	require.NoError(t, err)
	merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(forfeitScript).TapHash())
	require.NoError(t, err)
	leafScript := []*psbt.TaprootTapLeafScript{{
		ControlBlock: merkleProof.ControlBlock,
		Script:       merkleProof.Script,
		LeafVersion:  txscript.BaseLeafVersion,
	}}

	vtxoPkScript, err := arkscript.P2TRScript(vtxoTapKey)
	require.NoError(t, err)

	unrollScript := testArkdCheckpointTapscript(t, arkdKey.PubKey())
	checkpointPkScript, arkInputField := testCheckpointSpend(t, unrollScript, merkleProof.Script)

	arkTx := wire.NewMsgTx(2)
	checkpointPtxs := make([]*psbt.Packet, 0, nCheckpoints)
	prevArkTxs := make([]*wire.MsgTx, 0, nCheckpoints)
	entries := make([]arkade.EmulatorEntry, 0, nCheckpoints)
	for i := range nCheckpoints {
		// a distinct previous ark tx per input keeps the checkpoint txids distinct
		prevArkTx := wire.NewMsgTx(2)
		prevArkTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{0xaa, byte(i)}, Index: 0}})
		prevArkTx.AddTxOut(&wire.TxOut{Value: 5_000, PkScript: vtxoPkScript})

		checkpointTx := wire.NewMsgTx(2)
		checkpointTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: prevArkTx.TxHash(), Index: 0}})
		checkpointTx.AddTxOut(&wire.TxOut{Value: 5_000, PkScript: checkpointPkScript})
		checkpointTx.AddTxOut(txutils.AnchorOutput())
		checkpointPtx, err := psbt.NewFromUnsignedTx(checkpointTx)
		require.NoError(t, err)
		checkpointPtx.Inputs[0].WitnessUtxo = &wire.TxOut{Value: 5_000, PkScript: vtxoPkScript}
		checkpointPtx.Inputs[0].TaprootLeafScript = leafScript

		arkTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: checkpointPtx.UnsignedTx.TxHash(), Index: 0}})
		checkpointPtxs = append(checkpointPtxs, checkpointPtx)
		prevArkTxs = append(prevArkTxs, prevArkTx)
		entries = append(entries, arkade.EmulatorEntry{Vin: uint16(i), Script: arkadeScriptBytes})
	}

	arkTx.AddTxOut(&wire.TxOut{Value: 4_800, PkScript: vtxoPkScript})
	emulatorPacket, err := arkade.NewPacket(entries...)
	require.NoError(t, err)
	opReturnOut, err := extension.Extension{emulatorPacket}.TxOut()
	require.NoError(t, err)
	arkTx.AddTxOut(opReturnOut)

	arkPtx, err := psbt.NewFromUnsignedTx(arkTx)
	require.NoError(t, err)
	for i, checkpointPtx := range checkpointPtxs {
		arkPtx.Inputs[i].WitnessUtxo = checkpointPtx.UnsignedTx.TxOut[0]
		arkPtx.Inputs[i].TaprootLeafScript = []*psbt.TaprootTapLeafScript{arkInputField}
		require.NoError(t, txutils.SetArkPsbtField(arkPtx, i, arkade.PrevArkTxField, *prevArkTxs[i]))
	}

	lib := emulator.New(arkade.DefaultComputeLimits())

	// a cooperative arkd echoes the tx it was asked to countersign
	arkd := &fakeArkd{
		arkTxid:    arkPtx.UnsignedTx.TxID(),
		finalArkTx: encodePacket(t, arkPtx),
	}
	svc := &service{
		emulator:                lib,
		signer:                  signer{emulatorKey},
		arkdForfeitPkScript:     []byte{txscript.OP_TRUE},
		arkdCheckpointTapscript: unrollScript,
		arkd:                    arkd,
		indexer:                 &testIndexer{},
		arkdPubKey:              arkdKey.PubKey(),
		signerPubKeys:           []*btcec.PublicKey{emulatorKey.PubKey()},
	}

	return svc, emulator.OffchainTx{
		ArkTx:       arkPtx,
		Checkpoints: checkpointPtxs,
	}, arkd
}

type testIndexer struct {
	clientlib.Indexer
	vtxos           []clientlib.Vtxo
	vtxosErrs       []error
	vtxosCalls      int
	commitmentTxErr error
	commitmentCalls int
	closeCalls      int
}

func (i *testIndexer) Close() { i.closeCalls++ }

func (i *testIndexer) GetVtxos(context.Context, ...clientlib.GetVtxosOption) (*clientlib.VtxosResponse, error) {
	i.vtxosCalls++
	if len(i.vtxosErrs) > 0 {
		err := i.vtxosErrs[0]
		i.vtxosErrs = i.vtxosErrs[1:]
		return nil, err
	}
	return &clientlib.VtxosResponse{Vtxos: i.vtxos}, nil
}

func (i *testIndexer) GetCommitmentTx(context.Context, string) (*clientlib.CommitmentTx, error) {
	i.commitmentCalls++
	if i.commitmentTxErr != nil {
		return nil, i.commitmentTxErr
	}
	return &clientlib.CommitmentTx{}, nil
}

// unrelatedPacket is a well formed psbt that is not the tx under test.
func unrelatedPacket(t *testing.T) *psbt.Packet {
	t.Helper()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{0x99}, Index: 7}})
	tx.AddTxOut(&wire.TxOut{Value: 42, PkScript: []byte{txscript.OP_TRUE}})
	ptx, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)

	return ptx
}

// testArkdCheckpointTapscript mimics the CSV unroll leaf arkd derives from its
// forfeit key and publishes in GetInfo.
func testArkdCheckpointTapscript(t *testing.T, arkdKey *btcec.PublicKey) []byte {
	t.Helper()

	closure := &arkscript.CSVMultisigClosure{
		MultisigClosure: arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{arkdKey}},
		Locktime:        arklib.RelativeLocktime{Type: arklib.LocktimeTypeBlock, Value: 144},
	}
	tapscript, err := closure.Script()
	require.NoError(t, err)

	return tapscript
}

// testCheckpointSpend returns the checkpoint output offchain.BuildTxs produces
// for a vtxo spent through spentLeaf, plus the ark tx's leaf field for it.
func testCheckpointSpend(
	t *testing.T, unrollScript, spentLeaf []byte,
) ([]byte, *psbt.TaprootTapLeafScript) {
	t.Helper()

	unroll := &arkscript.CSVMultisigClosure{}
	valid, err := unroll.Decode(unrollScript)
	require.NoError(t, err)
	require.True(t, valid)

	spent, err := arkscript.DecodeClosure(spentLeaf)
	require.NoError(t, err)

	tapKey, tapTree, err := (&arkscript.TapscriptsVtxoScript{
		Closures: []arkscript.Closure{unroll, spent},
	}).TapTree()
	require.NoError(t, err)

	pkScript, err := arkscript.P2TRScript(tapKey)
	require.NoError(t, err)

	proof, err := tapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(spentLeaf).TapHash())
	require.NoError(t, err)

	return pkScript, &psbt.TaprootTapLeafScript{
		ControlBlock: proof.ControlBlock,
		Script:       proof.Script,
		LeafVersion:  txscript.BaseLeafVersion,
	}
}

type fakeArkd struct {
	arkTxid         string
	finalArkTx      string
	arkdCheckpoints []string
	submitErr       error
	finalizeErrs    []error

	// when set, SubmitTx countersigns the checkpoints it received instead of
	// returning arkdCheckpoints, keeping their signatures where echoSigs[i]
	echoSigs    []bool
	countersign *psbt.TaprootScriptSpendSig

	submitCalls       int
	submitCheckpoints []string
	finalizeCalls     int
	finalizeTxids     []string
	finalizePayloads  [][]string
	closeCalls        int
}

func (f *fakeArkd) SubmitTx(_ context.Context, _ string, checkpoints []string) (string, string, []string, error) {
	f.submitCalls++
	f.submitCheckpoints = checkpoints
	if f.submitErr != nil {
		return "", "", nil, f.submitErr
	}
	if f.echoSigs == nil {
		return f.arkTxid, f.finalArkTx, f.arkdCheckpoints, nil
	}

	rebuilt := make([]string, 0, len(checkpoints))
	for i, encoded := range checkpoints {
		submitted, err := psbt.NewFromRawBytes(strings.NewReader(encoded), true)
		if err != nil {
			return "", "", nil, err
		}
		arkdCp, err := psbt.NewFromUnsignedTx(submitted.UnsignedTx)
		if err != nil {
			return "", "", nil, err
		}
		arkdCp.Inputs[0].WitnessUtxo = submitted.Inputs[0].WitnessUtxo
		arkdCp.Inputs[0].TaprootLeafScript = submitted.Inputs[0].TaprootLeafScript
		var sigs []*psbt.TaprootScriptSpendSig
		if i < len(f.echoSigs) && f.echoSigs[i] {
			sigs = append(sigs, submitted.Inputs[0].TaprootScriptSpendSig...)
		}
		arkdCp.Inputs[0].TaprootScriptSpendSig = append(sigs, f.countersign)
		out, err := arkdCp.B64Encode()
		if err != nil {
			return "", "", nil, err
		}
		rebuilt = append(rebuilt, out)
	}
	return f.arkTxid, f.finalArkTx, rebuilt, nil
}

func (f *fakeArkd) FinalizeTx(_ context.Context, txid string, checkpoints []string) error {
	f.finalizeCalls++
	f.finalizeTxids = append(f.finalizeTxids, txid)
	f.finalizePayloads = append(f.finalizePayloads, append([]string(nil), checkpoints...))
	if len(f.finalizeErrs) == 0 {
		return nil
	}
	err := f.finalizeErrs[0]
	f.finalizeErrs = f.finalizeErrs[1:]
	return err
}

func (f *fakeArkd) Close() { f.closeCalls++ }

func testArkdCountersig() *psbt.TaprootScriptSpendSig {
	return &psbt.TaprootScriptSpendSig{
		XOnlyPubKey: bytes.Repeat([]byte{0xab}, 32),
		LeafHash:    bytes.Repeat([]byte{0xcd}, 32),
		Signature:   bytes.Repeat([]byte{0xee}, 64),
	}
}

// requireRedecodable proves the merged checkpoints still reach a client: psbt
// rejects a repeated (pubkey, leaf hash) script spend signature key.
func requireRedecodable(t *testing.T, checkpoints []*psbt.Packet) {
	t.Helper()
	for i, checkpoint := range checkpoints {
		_, err := psbt.NewFromRawBytes(strings.NewReader(encodePacket(t, checkpoint)), true)
		require.NoErrorf(t, err, "checkpoint %d", i)
	}
}

func hasSignature(sigs []*psbt.TaprootScriptSpendSig, want []byte) bool {
	for _, s := range sigs {
		if bytes.Equal(s.Signature, want) {
			return true
		}
	}
	return false
}

func encodePacket(t *testing.T, ptx *psbt.Packet) string {
	t.Helper()
	encoded, err := ptx.B64Encode()
	require.NoError(t, err)
	return encoded
}

func TestSignTxDeprecatedKey(t *testing.T) {
	newDeprecated := func(t *testing.T, validUntil time.Time) (*service, emulator.OffchainTx) {
		svc, tx, _ := newTestServiceWithCheckpoints(t, true, 2)
		currentKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		svc.deprecatedSigners = []signer{svc.signer}
		svc.signer = signer{currentKey}
		svc.deprecatedKeysValidUntil = &validUntil
		return svc, tx
	}

	t.Run("before cutoff signs ark and checkpoint inputs", func(t *testing.T) {
		svc, tx := newDeprecated(t, time.Now().Add(time.Hour))
		signed, err := signTx(t, svc, tx)
		require.NoError(t, err)

		tweaked := arkade.ComputeArkadeScriptPublicKey(
			svc.deprecatedSigners[0].secretKey.PubKey(), arkade.ArkadeScriptHash([]byte{txscript.OP_TRUE}),
		)
		for i := range signed.ArkTx.Inputs {
			require.True(t, signedBy(signed.ArkTx.Inputs[i].TaprootScriptSpendSig, tweaked))
		}
		for _, checkpoint := range signed.Checkpoints {
			require.True(t, signedBy(checkpoint.Inputs[0].TaprootScriptSpendSig, tweaked))
		}
		require.NoError(t, verifyNonArkdCheckpointSignatures(signed.Checkpoints, svc.arkdPubKey))
	})

	t.Run("after cutoff matches nothing", func(t *testing.T) {
		svc, tx := newDeprecated(t, time.Now().Add(-time.Hour))
		_, err := signTx(t, svc, tx)
		require.ErrorContains(t, err, "failed to find any valid input/entry pairs")
	})
}

// signTx emulates and signs tx in place like SubmitTx does, without submitting it.
func signTx(t *testing.T, svc *service, tx emulator.OffchainTx) (*emulator.OffchainTx, error) {
	requests, _, err := svc.emulator.EmulateOffchainTx(t.Context(), tx, emulator.OffchainData{})
	require.NoError(t, err)
	if _, err := svc.signRequests(requests); err != nil {
		return nil, err
	}
	return &tx, nil
}
