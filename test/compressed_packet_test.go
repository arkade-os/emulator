package test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/offchain"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestCompressedEmulatorPacket spends a contract whose arkade script is sent
// DEFLATE-compressed. The script must still run: a spend that breaks the
// covenant is refused, and one that satisfies it is signed and settles.
func TestCompressedEmulatorPacket(t *testing.T) {
	ctx := t.Context()
	alice, grpcAlice := setupArkSDK(t)
	defer grpcAlice.Close()

	const amount = 10000
	aliceAddr := fundAndSettleAlice(t, ctx, alice, amount)
	alicePkScript, err := script.P2TRScript(aliceAddr.VtxoTapKey)
	require.NoError(t, err)

	// Padded with no-ops so that the compressed packet is the smaller one.
	arkadeScript, err := txscript.NewScriptBuilder().
		AddOps(bytes.Repeat([]byte{arkade.OP_NOP}, 400)).
		AddInt64(0).AddOp(arkade.OP_INSPECTOUTPUTSCRIPTPUBKEY).
		AddOp(arkade.OP_1).AddOp(arkade.OP_EQUALVERIFY).
		AddData(alicePkScript[2:]).AddOp(arkade.OP_EQUAL).
		Script()
	require.NoError(t, err)

	bobWallet, _, bobPubKey := setupWallet(t, ctx)
	emulatorClient, emulatorPublicKey, conn := setupEmulatorClient(t, ctx)
	t.Cleanup(func() {
		//nolint:errcheck
		conn.Close()
	})
	indexerSvc := setupIndexer(t)

	contract := createVtxoScriptWithArkadeScript(
		bobPubKey, aliceAddr.Signer, emulatorPublicKey, arkade.ArkadeScriptHash(arkadeScript),
	)
	vtxoTapKey, vtxoTapTree, err := contract.TapTree()
	require.NoError(t, err)
	arkadeTapscript, err := contract.ForfeitClosures()[0].Script()
	require.NoError(t, err)
	merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(txscript.NewBaseTapLeaf(arkadeTapscript).TapHash())
	require.NoError(t, err)
	ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
	require.NoError(t, err)

	contractAddr := arklib.Address{HRP: "tark", VtxoTapKey: vtxoTapKey, Signer: aliceAddr.Signer}
	contractAddrStr, err := contractAddr.EncodeV0()
	require.NoError(t, err)

	txidRes, err := alice.SendOffChain(ctx, []clientlib.Receiver{{To: contractAddrStr, Amount: amount}})
	require.NoError(t, err)
	fundingTx, err := indexerSvc.GetVirtualTxs(ctx, []string{txidRes.Txid})
	require.NoError(t, err)
	require.Len(t, fundingTx.Txs, 1)
	fundingPtx, err := psbt.NewFromRawBytes(strings.NewReader(fundingTx.Txs[0]), true)
	require.NoError(t, err)

	vout := -1
	for i, out := range fundingPtx.UnsignedTx.TxOut {
		if bytes.Equal(out.PkScript[2:], schnorr.SerializePubKey(vtxoTapKey)) {
			vout = i
		}
	}
	require.NotEqual(t, -1, vout)

	infos, err := grpcAlice.GetInfo(ctx)
	require.NoError(t, err)
	checkpointScript, err := hex.DecodeString(infos.CheckpointTapscript)
	require.NoError(t, err)

	build := func(t *testing.T, payTo []byte) (*psbt.Packet, string, []string) {
		t.Helper()
		tx, checkpoints, err := offchain.BuildTxs(
			[]offchain.VtxoInput{{
				Outpoint:           &wire.OutPoint{Hash: fundingPtx.UnsignedTx.TxHash(), Index: uint32(vout)},
				Tapscript:          &waddrmgr.Tapscript{ControlBlock: ctrlBlock, RevealedScript: merkleProof.Script},
				Amount:             amount,
				RevealedTapscripts: []string{hex.EncodeToString(arkadeTapscript)},
			}},
			[]*wire.TxOut{{Value: amount, PkScript: payTo}},
			checkpointScript,
		)
		require.NoError(t, err)
		addCompressedEmulatorPacket(t, tx, []arkade.EmulatorEntry{{Vin: 0, Script: arkadeScript}})

		encoded, err := tx.B64Encode()
		require.NoError(t, err)
		signedTx, err := bobWallet.SignTransaction(ctx, encoded, nil)
		require.NoError(t, err)
		signedCheckpoints := make([]string, 0, len(checkpoints))
		for _, checkpoint := range checkpoints {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			signed, err := bobWallet.SignTransaction(ctx, encoded, nil)
			require.NoError(t, err)
			signedCheckpoints = append(signedCheckpoints, signed)
		}
		return tx, signedTx, signedCheckpoints
	}

	t.Run("covenant_violation_is_refused", func(t *testing.T) {
		_, signedTx, signedCheckpoints := build(t, []byte{txscript.OP_RETURN})
		_, _, err := emulatorClient.SubmitTx(ctx, signedTx, signedCheckpoints)
		require.Error(t, err)
	})

	t.Run("valid_spend_settles", func(t *testing.T) {
		tx, signedTx, signedCheckpoints := build(t, alicePkScript)

		plain, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: 0, Script: arkadeScript})
		require.NoError(t, err)
		plainData, err := plain.Serialize()
		require.NoError(t, err)
		compressedData, err := arkade.CompressedEmulatorPacket(plain).Serialize()
		require.NoError(t, err)
		require.Less(t, len(compressedData), len(plainData)/2)

		waitForVtxos := watchForPreconfirmedVtxos(t, indexerSvc, tx, 0)
		_, _, err = emulatorClient.SubmitTx(ctx, signedTx, signedCheckpoints)
		require.NoError(t, err)
		waitForVtxos()
	})
}
