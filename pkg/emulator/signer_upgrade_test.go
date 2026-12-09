package emulator

import (
	"bytes"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	arkintent "github.com/arkade-os/arkd/pkg/ark-lib/intent"
	arkscript "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// recursiveVtxo pays owner, cosigned by the emulator, under a covenant
// keeping its own script in output 0.
type recursiveVtxo struct {
	owner   *btcec.PublicKey
	program []byte
}

func newRecursiveVtxo(t *testing.T) recursiveVtxo {
	t.Helper()
	program, err := txscript.NewScriptBuilder().
		AddInt64(0).AddInt64(arkade.TunnelScriptPubKey).AddInt64(0).AddOp(arkade.OP_TUNNEL).Script()
	require.NoError(t, err)
	return recursiveVtxo{owner: upgradeTestKey(9).PubKey(), program: program}
}

func upgradeTestKey(b byte) *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return key
}

func (v recursiveVtxo) closures(signer *btcec.PublicKey) []arkscript.Closure {
	emulatorKey := arkade.ComputeArkadeScriptPublicKey(signer, arkade.ArkadeScriptHash(v.program))
	return []arkscript.Closure{
		&arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{v.owner, emulatorKey}},
		&arkscript.CSVMultisigClosure{
			MultisigClosure: arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{v.owner}},
			Locktime:        arklib.RelativeLocktime{Type: arklib.LocktimeTypeBlock, Value: 144},
		},
	}
}

// pkScript returns v locked to signer, built by arkd's own code, and its cosigned leaf.
func (v recursiveVtxo) pkScript(t *testing.T, signer *btcec.PublicKey) ([]byte, *psbt.TaprootTapLeafScript) {
	t.Helper()
	closures := v.closures(signer)
	tapKey, tapTree, err := (&arkscript.TapscriptsVtxoScript{Closures: closures}).TapTree()
	require.NoError(t, err)
	pkScript, err := arkscript.P2TRScript(tapKey)
	require.NoError(t, err)
	leaf, err := closures[0].Script()
	require.NoError(t, err)
	proof, err := tapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(leaf).TapHash())
	require.NoError(t, err)
	return pkScript, &psbt.TaprootTapLeafScript{
		ControlBlock: proof.ControlBlock, Script: proof.Script, LeafVersion: txscript.BaseLeafVersion,
	}
}

func (v recursiveVtxo) upgrade(t *testing.T, from, to *btcec.PublicKey) arkade.SignerUpgrade {
	t.Helper()
	var leaves [][]byte
	for _, closure := range v.closures(to) {
		leaf, err := closure.Script()
		require.NoError(t, err)
		leaves = append(leaves, leaf)
	}
	var hash [32]byte
	copy(hash[:], arkade.ArkadeScriptHash(v.program))
	return arkade.SignerUpgrade{
		From: from, To: to, InternalKey: arkscript.UnspendableKey(), Leaves: leaves,
		Roles: []arkade.SignerRole{{Leaf: 0, Key: 1, ScriptHash: hash}},
	}
}

func (v recursiveVtxo) funding(t *testing.T, signer *btcec.PublicKey) (*wire.MsgTx, *psbt.TaprootTapLeafScript) {
	t.Helper()
	pkScript, leaf := v.pkScript(t, signer)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{0xaa}}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(10_000, pkScript))
	return tx, leaf
}

// renewalOutputs pay v locked to renewed, under the covenant of input vin.
func (v recursiveVtxo) renewalOutputs(t *testing.T, renewed *btcec.PublicKey, vin uint16) []*wire.TxOut {
	t.Helper()
	pkScript, _ := v.pkScript(t, renewed)
	packet, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: vin, Script: v.program})
	require.NoError(t, err)
	opReturn, err := extension.Extension{packet}.TxOut()
	require.NoError(t, err)
	return []*wire.TxOut{wire.NewTxOut(10_000, pkScript), opReturn}
}

// renewal spends v locked to spent into output 0 paying v locked to renewed.
func (v recursiveVtxo) renewal(t *testing.T, spent, renewed *btcec.PublicKey) *psbt.Packet {
	t.Helper()
	prevTx, leaf := v.funding(t, spent)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: prevTx.TxHash()}, nil, nil))
	tx.TxOut = v.renewalOutputs(t, renewed, 0)
	ptx, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	ptx.Inputs[0].WitnessUtxo = prevTx.TxOut[0]
	ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{leaf}
	require.NoError(t, txutils.SetArkPsbtField(ptx, 0, arkade.PrevoutTxField, *prevTx))
	return ptx
}

// renewalIntent registers v locked to spent for a batch output paying v locked to renewed.
func (v recursiveVtxo) renewalIntent(t *testing.T, spent, renewed *btcec.PublicKey) Proof {
	t.Helper()
	prevTx, leaf := v.funding(t, spent)
	proof, err := arkintent.New("", []arkintent.Input{{
		OutPoint: &wire.OutPoint{Hash: prevTx.TxHash()}, WitnessUtxo: prevTx.TxOut[0],
	}}, v.renewalOutputs(t, renewed, 1))
	require.NoError(t, err)
	for i := range proof.Inputs {
		proof.Inputs[i].TaprootLeafScript = []*psbt.TaprootTapLeafScript{leaf}
	}
	require.NoError(t, txutils.SetArkPsbtField(&proof.Packet, 1, arkade.PrevArkTxField, *prevTx))
	return Proof{Proof: *proof}
}

func TestEmulateOnchainTxSignerUpgrade(t *testing.T) {
	t.Parallel()
	k0, k1, k2 := upgradeTestKey(1).PubKey(), upgradeTestKey(2).PubKey(), upgradeTestKey(3).PubKey()
	firstRotation := &arkade.SignerStatus{Active: k1, Deprecated: []*btcec.PublicKey{k0}}
	secondRotation := &arkade.SignerStatus{Active: k2, Deprecated: []*btcec.PublicKey{k0, k1}}
	vtxo := newRecursiveVtxo(t)

	tests := []struct {
		name           string
		status         *arkade.SignerStatus
		spent, renewed *btcec.PublicKey
		upgradeFrom    *btcec.PublicKey
		err            string
	}{
		{name: "first rotation", status: firstRotation, spent: k0, renewed: k1, upgradeFrom: k0},
		{name: "second rotation", status: secondRotation, spent: k1, renewed: k2, upgradeFrom: k1},
		{name: "both rotations at once", status: secondRotation, spent: k0, renewed: k2, upgradeFrom: k0},
		{name: "active signer kept", status: secondRotation, spent: k2, renewed: k2},
		{name: "renewal without upgrade", status: secondRotation, spent: k1, renewed: k2,
			err: "does not preserve source script"},
		{name: "upgrade from another deprecated signer", status: secondRotation, spent: k1, renewed: k2, upgradeFrom: k0,
			err: "does not preserve source script"},
		{name: "upgrade to a deprecated signer", status: secondRotation, spent: k0, renewed: k1, upgradeFrom: k0,
			err: "not approved for new outputs"},
		{name: "upgrades disabled", spent: k0, renewed: k1, upgradeFrom: k0, err: "not enabled"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ptx := vtxo.renewal(t, test.spent, test.renewed)
			if test.upgradeFrom != nil {
				require.NoError(t, arkade.SetSignerUpgrade(ptx, 0, vtxo.upgrade(t, test.upgradeFrom, test.renewed)))
			}
			txid := ptx.UnsignedTx.TxID()
			var opts []Option
			if test.status != nil {
				opts = append(opts, WithSignerStatus(*test.status))
			}

			requests, err := New(arkade.DefaultComputeLimits(), opts...).EmulateOnchainTx(t.Context(), OnchainTx{Tx: ptx})
			if test.err != "" {
				require.ErrorContains(t, err, test.err)
				require.ErrorContains(t, err, "txid="+txid)
				return
			}
			require.NoError(t, err)
			require.Len(t, requests, 1)
			require.Same(t, ptx, requests[0].Packet)
			require.Equal(t, txid, requests[0].Packet.UnsignedTx.TxID())
			require.Equal(t, xonlyHex([]*btcec.PublicKey{vtxo.owner, arkade.ComputeArkadeScriptPublicKey(
				test.spent, arkade.ArkadeScriptHash(vtxo.program),
			)}), xonlyHex(requests[0].ClosurePubKeys))
		})
	}
}

func TestEmulateBatchRegistrationSignerUpgrade(t *testing.T) {
	t.Parallel()
	k0, k1 := upgradeTestKey(1).PubKey(), upgradeTestKey(2).PubKey()
	svc := New(arkade.DefaultComputeLimits(), WithSignerStatus(arkade.SignerStatus{Active: k1, Deprecated: []*btcec.PublicKey{k0}}))
	vtxo := newRecursiveVtxo(t)
	registration := vtxo.renewalIntent(t, k0, k1)

	_, err := svc.EmulateBatchRegistration(t.Context(), registration, OffchainData{})
	require.ErrorContains(t, err, "does not preserve source script")

	require.NoError(t, arkade.SetSignerUpgrade(&registration.Proof.Packet, 0, vtxo.upgrade(t, k0, k1)))
	requests, err := svc.EmulateBatchRegistration(t.Context(), registration, OffchainData{})
	require.NoError(t, err)
	require.Len(t, requests, 2)
	for _, request := range requests {
		require.Same(t, registration.Proof.UnsignedTx, request.Packet.UnsignedTx)
	}
}

func TestSignerUpgradeOutsideEvaluatedOutputs(t *testing.T) {
	t.Parallel()
	request := func(ptx *psbt.Packet) {
		ptx.Outputs[0].Unknowns = append(ptx.Outputs[0].Unknowns, &psbt.Unknown{
			Key: append([]byte{txutils.ArkPsbtFieldKeyType}, arkade.ArkFieldSignerUpgrade...), Value: []byte{1},
		})
	}
	offchain, intents := loadFixtures(t, "offchain_tx.json").Valid, loadFixtures(t, "intent.json").Valid
	onchain, finalizations := loadFixtures(t, "onchain_tx.json").Valid, loadFixtures(t, "batch_finalization.json").Valid
	const invalidUpgrade = "invalid signer upgrade"

	t.Run("offchain tx", func(t *testing.T) {
		for _, c := range []fixtureCase{offchain[0], offchain[3]} {
			tx := offchainTx(t, c)
			request(tx.ArkTx)
			_, err := testService.EmulateOffchainTx(t.Context(), tx, offchainData(t, c))
			require.ErrorContains(t, err, invalidUpgrade, c.Name)
		}
	})
	t.Run("checkpoint", func(t *testing.T) {
		tx := offchainTx(t, offchain[0])
		request(tx.Checkpoints[0])
		_, err := testService.EmulateOffchainTx(t.Context(), tx, offchainData(t, offchain[0]))
		require.ErrorIs(t, err, errUnevaluatedSignerUpgrade)
	})
	t.Run("intent", func(t *testing.T) {
		for _, c := range []fixtureCase{intents[0], intents[5]} {
			registration := proofFixture(t, c.Proof, c.Message)
			request(&registration.Proof.Packet)
			_, err := testService.EmulateBatchRegistration(t.Context(), registration, offchainData(t, c))
			require.ErrorContains(t, err, invalidUpgrade, c.Name)
		}
	})
	t.Run("onchain tx", func(t *testing.T) {
		for _, c := range []fixtureCase{onchain[0], onchain[2]} {
			tx := decodePSBT(t, c.Tx)
			request(tx)
			_, err := testService.EmulateOnchainTx(t.Context(), OnchainTx{Tx: tx})
			require.ErrorContains(t, err, invalidUpgrade, c.Name)
		}
	})
	t.Run("signed proof", func(t *testing.T) {
		finalization := batchFinalization(t, finalizations[0])
		request(&finalization.Proofs[0].Proof.Packet)
		_, err := testService.EmulateBatchFinalization(t.Context(), finalization)
		require.ErrorContains(t, err, invalidUpgrade)

		finalization = batchFinalization(t, finalizations[0])
		k0, k1 := upgradeTestKey(1).PubKey(), upgradeTestKey(2).PubKey()
		upgrade := newRecursiveVtxo(t).upgrade(t, k0, k1)
		require.NoError(t, arkade.SetSignerUpgrade(&finalization.Proofs[0].Proof.Packet, 0, upgrade))
		_, err = testService.EmulateBatchFinalization(t.Context(), finalization)
		require.ErrorContains(t, err, "not enabled")
		status := WithSignerStatus(arkade.SignerStatus{Active: k1, Deprecated: []*btcec.PublicKey{k0}})
		_, err = New(arkade.DefaultComputeLimits(), status).EmulateBatchFinalization(t.Context(), finalization)
		require.ErrorContains(t, err, "does not render the output script")
	})
	t.Run("forfeit", func(t *testing.T) {
		finalization := batchFinalization(t, finalizations[0])
		request(finalization.Forfeits[0])
		_, err := testService.EmulateBatchFinalization(t.Context(), finalization)
		require.ErrorIs(t, err, errUnevaluatedSignerUpgrade)
	})
	t.Run("commitment tx", func(t *testing.T) {
		finalization := batchFinalization(t, finalizations[4])
		request(finalization.CommitmentTx)
		_, err := testService.EmulateBatchFinalization(t.Context(), finalization)
		require.ErrorIs(t, err, errUnevaluatedSignerUpgrade)
	})
	t.Run("forfeit the emulator does not sign", func(t *testing.T) {
		c := finalizations[8]
		finalization := batchFinalization(t, c)
		request(finalization.Forfeits[0])
		requests, err := testService.EmulateBatchFinalization(t.Context(), finalization)
		require.NoError(t, err)
		assertRequests(t, c.Requests, requests)
	})
}
