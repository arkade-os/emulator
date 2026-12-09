package test

import (
	"encoding/hex"
	"strings"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/offchain"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestSignerUpgrade renews a covenant locked to a deprecated signer into the
// same covenant locked to the current signer.
func TestSignerUpgrade(t *testing.T) {
	ctx := t.Context()
	emulatorClient, currentPubKey, _ := setupEmulatorClient(t, ctx)
	info, err := emulatorClient.GetInfo(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, info.DeprecatedSignerPublicKeys)
	deprecatedPubKeyBytes, err := hex.DecodeString(info.DeprecatedSignerPublicKeys[0])
	require.NoError(t, err)
	deprecatedPubKey, err := btcec.ParsePubKey(deprecatedPubKeyBytes)
	require.NoError(t, err)

	alice, grpcAlice := setupArkSDK(t)
	t.Cleanup(func() { grpcAlice.Close() })
	bobWallet, _, bobPubKey := setupWallet(t, ctx)
	aliceAddr := fundAndSettleAlice(t, ctx, alice, 10_000)
	indexerSvc := setupIndexer(t)

	arkadeScript, err := txscript.NewScriptBuilder().
		AddInt64(0).AddInt64(arkade.TunnelScriptPubKey).AddInt64(0).AddOp(arkade.OP_TUNNEL).Script()
	require.NoError(t, err)
	scriptHash := arkade.ArkadeScriptHash(arkadeScript)
	deprecatedVtxo := createVtxoScriptWithArkadeScript(bobPubKey, aliceAddr.Signer, deprecatedPubKey, scriptHash)
	currentVtxo := createVtxoScriptWithArkadeScript(bobPubKey, aliceAddr.Signer, currentPubKey, scriptHash)

	deprecatedTapKey, deprecatedTapTree, err := deprecatedVtxo.TapTree()
	require.NoError(t, err)
	arkadeTapscript, err := deprecatedVtxo.Closures[0].Script()
	require.NoError(t, err)
	merkleProof, err := deprecatedTapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(arkadeTapscript).TapHash())
	require.NoError(t, err)
	ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
	require.NoError(t, err)

	contractAddress, err := (&arklib.Address{
		HRP: "tark", VtxoTapKey: deprecatedTapKey, Signer: aliceAddr.Signer,
	}).EncodeV0()
	require.NoError(t, err)
	txidRes, err := alice.SendOffChain(ctx, []clientlib.Receiver{{To: contractAddress, Amount: 10_000}})
	require.NoError(t, err)
	fundingTx, err := indexerSvc.GetVirtualTxs(ctx, []string{txidRes.Txid})
	require.NoError(t, err)
	fundingPtx, err := psbt.NewFromRawBytes(strings.NewReader(fundingTx.Txs[0]), true)
	require.NoError(t, err)

	currentTapKey, _, err := currentVtxo.TapTree()
	require.NoError(t, err)
	currentPkScript, err := script.P2TRScript(currentTapKey)
	require.NoError(t, err)
	arkInfo, err := grpcAlice.GetInfo(ctx)
	require.NoError(t, err)
	checkpointTapscript, err := hex.DecodeString(arkInfo.CheckpointTapscript)
	require.NoError(t, err)

	tx, checkpoints, err := offchain.BuildTxs(
		[]offchain.VtxoInput{{
			Outpoint:           &wire.OutPoint{Hash: fundingPtx.UnsignedTx.TxHash(), Index: 0},
			Tapscript:          &waddrmgr.Tapscript{ControlBlock: ctrlBlock, RevealedScript: merkleProof.Script},
			Amount:             10_000,
			RevealedTapscripts: []string{hex.EncodeToString(arkadeTapscript)},
		}},
		[]*wire.TxOut{{Value: 10_000, PkScript: currentPkScript}},
		checkpointTapscript,
	)
	require.NoError(t, err)
	addEmulatorPacket(t, tx, []arkade.EmulatorEntry{{Vin: 0, Script: arkadeScript}})

	encodedTx, err := tx.B64Encode()
	require.NoError(t, err)
	signedTx, err := bobWallet.SignTransaction(ctx, encodedTx, nil)
	require.NoError(t, err)
	signedCheckpoints := make([]string, 0, len(checkpoints))
	for _, checkpoint := range checkpoints {
		encoded, err := checkpoint.B64Encode()
		require.NoError(t, err)
		signed, err := bobWallet.SignTransaction(ctx, encoded, nil)
		require.NoError(t, err)
		signedCheckpoints = append(signedCheckpoints, signed)
	}

	// the covenant rejects the renewal until the same signed tx carries the upgrade
	_, _, err = emulatorClient.SubmitTx(ctx, signedTx, signedCheckpoints)
	require.Error(t, err)

	// signatures do not cover psbt fields: the signed tx is annotated as is
	upgradedPtx, err := psbt.NewFromRawBytes(strings.NewReader(signedTx), true)
	require.NoError(t, err)
	leaf, err := currentVtxo.Closures[0].Script()
	require.NoError(t, err)
	var role arkade.SignerRole
	role.Key = 2 // createVtxoScriptWithArkadeScript orders the keys bob, alice, emulator
	copy(role.ScriptHash[:], scriptHash)
	require.NoError(t, arkade.SetSignerUpgrade(upgradedPtx, 0, arkade.SignerUpgrade{
		From: deprecatedPubKey, To: currentPubKey, InternalKey: script.UnspendableKey(),
		Leaves: [][]byte{leaf}, Roles: []arkade.SignerRole{role},
	}))
	upgradedTx, err := upgradedPtx.B64Encode()
	require.NoError(t, err)

	waitForVtxos := watchForPreconfirmedVtxos(t, indexerSvc, tx, 0)
	_, _, err = emulatorClient.SubmitTx(ctx, upgradedTx, signedCheckpoints)
	require.NoError(t, err)
	waitForVtxos()
}
