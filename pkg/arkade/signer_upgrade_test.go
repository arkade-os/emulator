package arkade

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	scriptlib "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

type upgradeFixture struct {
	old, current, owner *btcec.PublicKey
	hash                [32]byte
	status              *SignerStatus
}

func testKey(b byte) *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return key
}

func newUpgradeFixture() upgradeFixture {
	f := upgradeFixture{old: testKey(1).PubKey(), current: testKey(2).PubKey(), owner: testKey(3).PubKey()}
	copy(f.hash[:], ArkadeScriptHash([]byte{OP_TRUE}))
	f.status = &SignerStatus{Active: f.current, Deprecated: []*btcec.PublicKey{f.old}}
	return f
}

// leaves is a VTXO paying owner, with signer's emulator role at leaf 0 key 1.
func (f upgradeFixture) leaves(t *testing.T, signer *btcec.PublicKey) [][]byte {
	t.Helper()
	closures := []scriptlib.Closure{
		&scriptlib.MultisigClosure{PubKeys: []*btcec.PublicKey{f.owner, ComputeArkadeScriptPublicKey(signer, f.hash[:])}},
		&scriptlib.CSVMultisigClosure{
			MultisigClosure: scriptlib.MultisigClosure{PubKeys: []*btcec.PublicKey{f.owner}},
			Locktime:        arklib.RelativeLocktime{Type: arklib.LocktimeTypeBlock, Value: 144},
		},
	}
	leaves := make([][]byte, len(closures))
	for i, closure := range closures {
		script, err := closure.Script()
		require.NoError(t, err)
		leaves[i] = script
	}
	return leaves
}

func (f upgradeFixture) pkScript(t *testing.T, signer *btcec.PublicKey) []byte {
	t.Helper()
	return renderLeaves(t, scriptlib.UnspendableKey(), f.leaves(t, signer))
}

func (f upgradeFixture) upgrade(t *testing.T, from, to *btcec.PublicKey) SignerUpgrade {
	return SignerUpgrade{
		From: from, To: to, InternalKey: scriptlib.UnspendableKey(),
		Leaves: f.leaves(t, to), Roles: []SignerRole{{Leaf: 0, Key: 1, ScriptHash: f.hash}},
	}
}

func renderLeaves(t *testing.T, internalKey *btcec.PublicKey, scripts [][]byte) []byte {
	t.Helper()
	leaves := make([]txscript.TapLeaf, len(scripts))
	for i, script := range scripts {
		leaves[i] = txscript.NewBaseTapLeaf(script)
	}
	pkScript, err := taprootScript(internalKey, leaves)
	require.NoError(t, err)
	return pkScript
}

func upgradePacket(t *testing.T, outputs ...*wire.TxOut) *psbt.Packet {
	t.Helper()
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, nil, nil))
	for _, out := range outputs {
		tx.AddTxOut(out)
	}
	ptx, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	return ptx
}

// upgradedPacket pays to's form at output 0 and requests from -> to there.
func (f upgradeFixture) upgradedPacket(t *testing.T, from, to *btcec.PublicKey) *psbt.Packet {
	t.Helper()
	ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, to)))
	require.NoError(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, from, to)))
	return ptx
}

func TestSignerUpgradeEncoding(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	u := f.upgrade(t, f.old, f.current)
	encoded, err := u.encode()
	require.NoError(t, err)

	decoded, err := decodeSignerUpgrade(encoded)
	require.NoError(t, err)
	reencoded, err := decoded.encode()
	require.NoError(t, err)
	require.Equal(t, encoded, reencoded)

	leafCount := 1 + 3*32
	mutations := map[string]func([]byte) []byte{
		"unknown version":     func(b []byte) []byte { b[0] = 2; return b },
		"trailing byte":       func(b []byte) []byte { return append(b, 0) },
		"truncated":           func(b []byte) []byte { return b[:len(b)-1] },
		"invalid x-only key":  func(b []byte) []byte { copy(b[1:33], bytes.Repeat([]byte{0xff}, 32)); return b },
		"zero script hash":    func(b []byte) []byte { copy(b[len(b)-32:], make([]byte, 32)); return b },
		"script hash above n": func(b []byte) []byte { copy(b[len(b)-32:], bytes.Repeat([]byte{0xff}, 32)); return b },
		"non-canonical leaf count": func(b []byte) []byte {
			return append(append(append([]byte{}, b[:leafCount]...), 0xfd, b[leafCount], 0), b[leafCount+1:]...)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			_, err := decodeSignerUpgrade(mutate(bytes.Clone(encoded)))
			require.Error(t, err)
		})
	}

	invalid := map[string]func(*SignerUpgrade){
		"no roles":        func(u *SignerUpgrade) { u.Roles = nil },
		"no leaves":       func(u *SignerUpgrade) { u.Leaves = nil },
		"empty leaf":      func(u *SignerUpgrade) { u.Leaves[1] = nil },
		"role leaf range": func(u *SignerUpgrade) { u.Roles[0].Leaf = 2 },
		"negative key":    func(u *SignerUpgrade) { u.Roles[0].Key = -1 },
		"duplicate role":  func(u *SignerUpgrade) { u.Roles = append(u.Roles, u.Roles[0]) },
		"unsorted roles": func(u *SignerUpgrade) {
			u.Roles = []SignerRole{{Leaf: 1, Key: 0, ScriptHash: f.hash}, {Leaf: 0, Key: 1, ScriptHash: f.hash}}
		},
		"missing key": func(u *SignerUpgrade) { u.InternalKey = nil },
	}
	for name, mutate := range invalid {
		t.Run(name, func(t *testing.T) {
			u := f.upgrade(t, f.old, f.current)
			mutate(&u)
			_, err := u.encode()
			require.Error(t, err)
		})
	}
}

func TestProjectSignerUpgradesEligibility(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	other := testKey(4).PubKey()
	unknown := testKey(5).PubKey()

	tests := []struct {
		name     string
		from, to *btcec.PublicKey
		status   *SignerStatus
		err      string
	}{
		{name: "deprecated to active", from: f.old, to: f.current, status: f.status},
		{name: "same key", from: f.current, to: f.current, status: f.status, err: "must change the signer"},
		{name: "deprecated to deprecated", from: f.old, to: other, err: "not approved for new outputs",
			status: &SignerStatus{Active: f.current, Deprecated: []*btcec.PublicKey{f.old, other}}},
		{name: "active to deprecated", from: f.current, to: f.old, status: f.status, err: "not a deprecated signer"},
		{name: "unknown to active", from: unknown, to: f.current, status: f.status, err: "not a deprecated signer"},
		{name: "deprecated to unknown", from: f.old, to: unknown, status: f.status, err: "not approved for new outputs"},
		{name: "active listed as deprecated", from: f.old, to: f.current, err: "not approved for new outputs",
			status: &SignerStatus{Active: f.current, Deprecated: []*btcec.PublicKey{f.old, f.current}}},
		{name: "no status", from: f.old, to: f.current, err: "not enabled"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ptx := f.upgradedPacket(t, test.from, test.to)
			actualTxid := ptx.UnsignedTx.TxHash()
			projected, err := ProjectSignerUpgrades(ptx, test.status)
			if test.err != "" {
				require.ErrorContains(t, err, test.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, f.pkScript(t, test.from), projected.TxOut[0].PkScript)
			require.Equal(t, f.pkScript(t, test.to), ptx.UnsignedTx.TxOut[0].PkScript)
			require.Equal(t, actualTxid, ptx.UnsignedTx.TxHash())
			require.NotEqual(t, actualTxid, projected.TxHash())
		})
	}
}

func TestProjectSignerUpgradesWithoutFieldIsTheActualTx(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))
	projected, err := ProjectSignerUpgrades(ptx, nil)
	require.NoError(t, err)
	require.Same(t, ptx.UnsignedTx, projected)

	ptx.UnsignedTx.AddTxOut(wire.NewTxOut(1, []byte{OP_TRUE}))
	projected, err = ProjectSignerUpgrades(ptx, nil)
	require.NoError(t, err)
	require.Same(t, ptx.UnsignedTx, projected)
}

func TestProjectSignerUpgradesRejectsDescriptorMismatch(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	stranger := upgradeFixture{owner: testKey(6).PubKey(), hash: f.hash}
	otherHash := [32]byte{7}

	nonCanonical := append([]byte{txscript.OP_DATA_1, 16, txscript.OP_CHECKSEQUENCEVERIFY, txscript.OP_DROP},
		f.leaves(t, f.current)[0]...)

	tests := []struct {
		name   string
		mutate func(*SignerUpgrade)
		output []byte
		err    string
	}{
		{name: "other owner", mutate: func(u *SignerUpgrade) {
			u.Leaves = upgradeFixture{owner: stranger.owner, hash: f.hash}.leaves(t, f.current)
		}, err: "does not render"},
		{name: "extra leaf", mutate: func(u *SignerUpgrade) { u.Leaves = append(u.Leaves, []byte{OP_TRUE}) }, err: "does not render"},
		{name: "other internal key", mutate: func(u *SignerUpgrade) { u.InternalKey = f.owner }, err: "does not render"},
		{name: "output pays another script", output: stranger.pkScript(t, f.current), err: "does not render"},
		{name: "role on owner key", mutate: func(u *SignerUpgrade) { u.Roles[0].Key = 0 }, err: "is not the signer"},
		{name: "role with another script hash", mutate: func(u *SignerUpgrade) { u.Roles[0].ScriptHash = otherHash }, err: "is not the signer"},
		{name: "role on leaf without signer", mutate: func(u *SignerUpgrade) { u.Roles[0] = SignerRole{Leaf: 1, ScriptHash: f.hash} }, err: "is not the signer"},
		{name: "role key out of range", mutate: func(u *SignerUpgrade) { u.Roles[0].Key = 2 }, err: "out of range"},
		{name: "role on non-closure leaf", mutate: func(u *SignerUpgrade) { u.Leaves[0] = []byte{OP_TRUE} }, err: "leaf 0"},
		{name: "non-canonical closure", mutate: func(u *SignerUpgrade) {
			u.Leaves[0] = nonCanonical
			u.Roles[0].Key = 1
		}, output: renderLeaves(t, scriptlib.UnspendableKey(), [][]byte{nonCanonical, f.leaves(t, f.current)[1]}), err: "not a canonical closure"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := f.pkScript(t, f.current)
			if test.output != nil {
				output = test.output
			}
			u := f.upgrade(t, f.old, f.current)
			if test.mutate != nil {
				test.mutate(&u)
			}
			ptx := upgradePacket(t, wire.NewTxOut(1_000, output))
			require.NoError(t, SetSignerUpgrade(ptx, 0, u))
			_, err := ProjectSignerUpgrades(ptx, f.status)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestSignerUpgradeFieldPlacement(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	field := func(t *testing.T) *psbt.Unknown {
		ptx := f.upgradedPacket(t, f.old, f.current)
		return ptx.Outputs[0].Unknowns[0]
	}

	tests := []struct {
		name  string
		build func(*testing.T) *psbt.Packet
		err   string
	}{
		{name: "duplicate", err: "duplicate signer upgrade", build: func(t *testing.T) *psbt.Packet {
			ptx := f.upgradedPacket(t, f.old, f.current)
			dup := *field(t)
			dup.Value = append(bytes.Clone(dup.Value), 0)
			ptx.Outputs[0].Unknowns = append(ptx.Outputs[0].Unknowns, &dup)
			return ptx
		}},
		{name: "bare name key", err: "malformed signer upgrade key", build: func(t *testing.T) *psbt.Packet {
			ptx := f.upgradedPacket(t, f.old, f.current)
			ptx.Outputs[0].Unknowns[0].Key = bytes.Clone(ArkFieldSignerUpgrade)
			return ptx
		}},
		{name: "suffixed key", err: "malformed signer upgrade key", build: func(t *testing.T) *psbt.Packet {
			ptx := f.upgradedPacket(t, f.old, f.current)
			ptx.Outputs[0].Unknowns[0].Key = append(ptx.Outputs[0].Unknowns[0].Key, '2')
			return ptx
		}},
		{name: "input map", err: "input 0", build: func(t *testing.T) *psbt.Packet {
			ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))
			ptx.Inputs[0].Unknowns = append(ptx.Inputs[0].Unknowns, field(t))
			return ptx
		}},
		{name: "global map", err: "global map", build: func(t *testing.T) *psbt.Packet {
			ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))
			ptx.Unknowns = append(ptx.Unknowns, field(t))
			return ptx
		}},
		{name: "missing output map", err: "malformed psbt", build: func(t *testing.T) *psbt.Packet {
			ptx := f.upgradedPacket(t, f.old, f.current)
			ptx.UnsignedTx.AddTxOut(wire.NewTxOut(1, []byte{OP_TRUE}))
			return ptx
		}},
		{name: "oversized", err: "exceed", build: func(t *testing.T) *psbt.Packet {
			ptx := f.upgradedPacket(t, f.old, f.current)
			ptx.Outputs[0].Unknowns[0].Value = make([]byte, MaxSignerUpgradeBytes+1)
			return ptx
		}},
		{name: "too many roles", err: "exceed", build: func(t *testing.T) *psbt.Packet {
			u := f.upgrade(t, f.old, f.current)
			u.Roles = nil
			for key := range MaxSignerUpgradeRoles/2 + 1 {
				u.Roles = append(u.Roles, SignerRole{Leaf: 0, Key: key, ScriptHash: f.hash})
			}
			ptx := upgradePacket(t, wire.NewTxOut(1, f.pkScript(t, f.current)), wire.NewTxOut(1, f.pkScript(t, f.current)))
			require.NoError(t, SetSignerUpgrade(ptx, 0, u))
			require.NoError(t, SetSignerUpgrade(ptx, 1, u))
			return ptx
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ptx := test.build(t)
			require.True(t, HasSignerUpgradeField(ptx))
			_, err := ProjectSignerUpgrades(ptx, f.status)
			require.ErrorContains(t, err, test.err)
		})
	}

	ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))
	require.False(t, HasSignerUpgradeField(ptx))
	require.Error(t, SetSignerUpgrade(ptx, 1, f.upgrade(t, f.old, f.current)))
	require.NoError(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, f.old, f.current)))
	require.ErrorContains(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, f.old, f.current)), "already requests")
}

func TestProjectSignerUpgradesProjectsOnlyAnnotatedOutputs(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	g := upgradeFixture{owner: testKey(8).PubKey(), hash: [32]byte{9}}
	ptx := upgradePacket(t,
		wire.NewTxOut(1_000, f.pkScript(t, f.current)),
		wire.NewTxOut(2_000, g.pkScript(t, f.current)),
		wire.NewTxOut(3_000, f.pkScript(t, f.current)),
	)
	require.NoError(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, f.old, f.current)))
	require.NoError(t, SetSignerUpgrade(ptx, 1, g.upgrade(t, f.old, f.current)))

	projected, err := ProjectSignerUpgrades(ptx, f.status)
	require.NoError(t, err)
	require.Equal(t, f.pkScript(t, f.old), projected.TxOut[0].PkScript)
	require.Equal(t, g.pkScript(t, f.old), projected.TxOut[1].PkScript)
	require.Equal(t, f.pkScript(t, f.current), projected.TxOut[2].PkScript)
	for i, out := range projected.TxOut {
		require.Equal(t, ptx.UnsignedTx.TxOut[i].Value, out.Value)
	}

	again, err := ProjectSignerUpgrades(ptx, f.status)
	require.NoError(t, err)
	require.Equal(t, projected.TxHash(), again.TxHash())
}

func TestProjectSignerUpgradesRejectsFreshIssuance(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	explicit := asset.AssetId{Txid: chainhash.Hash{3}, Index: 1}
	for name, id := range map[string]*asset.AssetId{"fresh": nil, "explicit": &explicit} {
		t.Run(name, func(t *testing.T) {
			ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)), assetOutput(t, id))
			require.NoError(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, f.old, f.current)))
			_, err := ProjectSignerUpgrades(ptx, f.status)
			if id == nil {
				require.ErrorContains(t, err, "fresh issuance")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestProjectSignerUpgradesChecksOutputTaprootFields(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	tree := func(leaves [][]byte) []byte {
		hexLeaves := make(txutils.TapTree, len(leaves))
		for i, leaf := range leaves {
			hexLeaves[i] = hex.EncodeToString(leaf)
		}
		encoded, err := hexLeaves.Encode()
		require.NoError(t, err)
		return encoded
	}

	tests := []struct {
		name   string
		output psbt.POutput
		err    string
	}{
		{name: "matching", output: psbt.POutput{
			TaprootInternalKey: schnorr.SerializePubKey(scriptlib.UnspendableKey()),
			TaprootTapTree:     tree(f.leaves(t, f.current)),
		}},
		{name: "other internal key", output: psbt.POutput{TaprootInternalKey: schnorr.SerializePubKey(f.owner)}, err: "internal key"},
		{name: "other leaves", output: psbt.POutput{TaprootTapTree: tree(f.leaves(t, f.old))}, err: "taproot tree"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ptx := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))
			ptx.Outputs[0] = test.output
			require.NoError(t, SetSignerUpgrade(ptx, 0, f.upgrade(t, f.old, f.current)))
			_, err := ProjectSignerUpgrades(ptx, f.status)
			if test.err == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.err)
		})
	}
}

// The upgraded output is what every observation of the VM sees, and only there.
func TestSignerUpgradeIsWhatTheVMSees(t *testing.T) {
	t.Parallel()
	f := newUpgradeFixture()
	ptx := f.upgradedPacket(t, f.old, f.current)
	actual := ptx.UnsignedTx
	actualTxid := actual.TxHash()
	projected, err := ProjectSignerUpgrades(ptx, f.status)
	require.NoError(t, err)

	outpoint := actual.TxIn[0].PreviousOutPoint
	prevOutFetcher := newTestArkPrevOutFetcher(txscript.NewMultiPrevOutFetcher(map[wire.OutPoint]*wire.TxOut{
		outpoint: {Value: 1_000, PkScript: f.pkScript(t, f.old)},
	}), nil, nil)
	spendingLeaf := txscript.NewBaseTapLeaf([]byte{OP_TRUE})
	digest := func(tx *wire.MsgTx) []byte {
		d, err := CalcArkadeScriptSignatureHash(
			txscript.NewTxSigHashes(tx, prevOutFetcher), txscript.SigHashDefault, tx, 0, prevOutFetcher, spendingLeaf,
		)
		require.NoError(t, err)
		return d
	}
	require.NotEqual(t, digest(actual), digest(projected))

	user := testKey(10)
	sig, err := schnorr.Sign(user, digest(projected))
	require.NoError(t, err)
	projectedTxid := projected.TxHash()

	tests := map[string]struct {
		script  *txscript.ScriptBuilder
		witness wire.TxWitness
	}{
		"output script": {script: txscript.NewScriptBuilder().AddInt64(0).AddOp(OP_INSPECTOUTPUTSCRIPTPUBKEY).
			AddOp(OP_1).AddOp(OP_EQUALVERIFY).AddData(f.pkScript(t, f.old)[2:]).AddOp(OP_EQUAL)},
		"tunnel keeps the source script": {script: txscript.NewScriptBuilder().
			AddInt64(0).AddInt64(TunnelScriptPubKey).AddInt64(0).AddOp(OP_TUNNEL)},
		"txid":    {script: txscript.NewScriptBuilder().AddOp(OP_TXID).AddData(projectedTxid[:]).AddOp(OP_EQUAL)},
		"sighash": {script: txscript.NewScriptBuilder().AddOp(OP_0).AddOp(OP_SIGHASH).AddData(digest(projected)).AddOp(OP_EQUAL)},
		"checksig": {
			script:  txscript.NewScriptBuilder().AddData(schnorr.SerializePubKey(user.PubKey())).AddOp(OP_CHECKSIG),
			witness: wire.TxWitness{sig.Serialize()},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			raw, err := test.script.Script()
			require.NoError(t, err)
			script := &ArkadeScript{script: raw, witness: test.witness, spendingTapLeaf: spendingLeaf}
			require.NoError(t, script.Execute(projected, prevOutFetcher, 0))
			require.Error(t, script.Execute(actual, prevOutFetcher, 0))
			require.Equal(t, actualTxid, actual.TxHash())
		})
	}
}

// assetOutput issues asset id, or a fresh asset if id is nil.
func assetOutput(t *testing.T, id *asset.AssetId) *wire.TxOut {
	t.Helper()
	group := fallbackFuzzAssetGroup()
	group.AssetId = id
	packet, err := asset.NewPacket([]asset.AssetGroup{group})
	require.NoError(t, err)
	out, err := extension.Extension{packet}.TxOut()
	require.NoError(t, err)
	return out
}

type upgradeVector struct {
	Name        string          `json:"name"`
	Active      string          `json:"active"`
	Deprecated  []string        `json:"deprecated"`
	Upgrades    []vectorUpgrade `json:"upgrades"`
	PSBT        string          `json:"psbt"`
	ProjectedTx string          `json:"projectedTx,omitempty"`
	Error       string          `json:"error,omitempty"`
}

// vectorUpgrade spells out the field of an output, for encoders to reproduce Value.
type vectorUpgrade struct {
	Output      int          `json:"output"`
	From        string       `json:"from"`
	To          string       `json:"to"`
	InternalKey string       `json:"internalKey"`
	Leaves      []string     `json:"leaves"`
	Roles       []vectorRole `json:"roles"`
	Value       string       `json:"value"`
}

type vectorRole struct {
	Leaf       int    `json:"leaf"`
	Key        int    `json:"key"`
	ScriptHash string `json:"scriptHash"`
}

func xOnlyHex(key *btcec.PublicKey) string { return hex.EncodeToString(schnorr.SerializePubKey(key)) }

func newUpgradeVector(t *testing.T, name string, status *SignerStatus, ptx *psbt.Packet) upgradeVector {
	t.Helper()
	v := upgradeVector{Name: name, Active: xOnlyHex(status.Active)}
	for _, key := range status.Deprecated {
		v.Deprecated = append(v.Deprecated, xOnlyHex(key))
	}
	for i, output := range ptx.Outputs {
		for _, field := range output.Unknowns {
			u, err := decodeSignerUpgrade(field.Value)
			require.NoError(t, err)
			vu := vectorUpgrade{
				Output: i, From: xOnlyHex(u.From), To: xOnlyHex(u.To), InternalKey: xOnlyHex(u.InternalKey),
				Value: hex.EncodeToString(field.Value),
			}
			for _, leaf := range u.Leaves {
				vu.Leaves = append(vu.Leaves, hex.EncodeToString(leaf))
			}
			for _, role := range u.Roles {
				vu.Roles = append(vu.Roles, vectorRole{role.Leaf, role.Key, hex.EncodeToString(role.ScriptHash[:])})
			}
			v.Upgrades = append(v.Upgrades, vu)
		}
	}
	var err error
	v.PSBT, err = ptx.B64Encode()
	require.NoError(t, err)
	projected, err := ProjectSignerUpgrades(ptx, status)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	var tx bytes.Buffer
	require.NoError(t, projected.Serialize(&tx))
	v.ProjectedTx = hex.EncodeToString(tx.Bytes())
	return v
}

// TestSignerUpgradeVectors pins the reference vectors other implementations
// check against. UPDATE_VECTORS=1 rewrites them.
func TestSignerUpgradeVectors(t *testing.T) {
	f := newUpgradeFixture()
	g := upgradeFixture{owner: testKey(8).PubKey(), hash: [32]byte{9}}
	other := testKey(4).PubKey()

	twins := upgradePacket(t,
		wire.NewTxOut(1_000, f.pkScript(t, f.current)),
		wire.NewTxOut(2_000, g.pkScript(t, f.current)),
		wire.NewTxOut(3_000, f.pkScript(t, f.current)),
	)
	require.NoError(t, SetSignerUpgrade(twins, 0, f.upgrade(t, f.old, f.current)))
	require.NoError(t, SetSignerUpgrade(twins, 1, g.upgrade(t, f.old, f.current)))
	mismatch := upgradePacket(t, wire.NewTxOut(1_000, g.pkScript(t, f.current)))
	require.NoError(t, SetSignerUpgrade(mismatch, 0, f.upgrade(t, f.old, f.current)))
	fresh := upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)), assetOutput(t, nil))
	require.NoError(t, SetSignerUpgrade(fresh, 0, f.upgrade(t, f.old, f.current)))

	vectors := []upgradeVector{
		newUpgradeVector(t, "no signer upgrade", f.status, upgradePacket(t, wire.NewTxOut(1_000, f.pkScript(t, f.current)))),
		newUpgradeVector(t, "deprecated signer upgraded to the active one", f.status, f.upgradedPacket(t, f.old, f.current)),
		newUpgradeVector(t, "upgraded outputs beside an identical unannotated one", f.status, twins),
		newUpgradeVector(t, "upgrade to another deprecated signer",
			&SignerStatus{Active: f.current, Deprecated: []*btcec.PublicKey{f.old, other}}, f.upgradedPacket(t, f.old, other)),
		newUpgradeVector(t, "descriptor of another output", f.status, mismatch),
		newUpgradeVector(t, "fresh issuance", f.status, fresh),
	}

	const path = "testdata/signer_upgrade.json"
	if os.Getenv("UPDATE_VECTORS") != "" {
		encoded, err := json.MarshalIndent(vectors, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, append(encoded, '\n'), 0o644))
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var pinned []upgradeVector
	require.NoError(t, json.Unmarshal(data, &pinned))
	require.Equal(t, pinned, vectors)

	// the pinned file alone reproduces its results, as other implementations use it
	for _, v := range pinned {
		ptx, err := psbt.NewFromRawBytes(strings.NewReader(v.PSBT), true)
		require.NoError(t, err, v.Name)
		status := &SignerStatus{Active: parseXOnly(t, v.Active)}
		for _, key := range v.Deprecated {
			status.Deprecated = append(status.Deprecated, parseXOnly(t, key))
		}
		projected, err := ProjectSignerUpgrades(ptx, status)
		if v.Error != "" {
			require.EqualError(t, err, v.Error, v.Name)
		} else {
			require.NoError(t, err, v.Name)
			var tx bytes.Buffer
			require.NoError(t, projected.Serialize(&tx))
			require.Equal(t, v.ProjectedTx, hex.EncodeToString(tx.Bytes()), v.Name)
		}
		for _, vu := range v.Upgrades {
			u := SignerUpgrade{From: parseXOnly(t, vu.From), To: parseXOnly(t, vu.To), InternalKey: parseXOnly(t, vu.InternalKey)}
			for _, leaf := range vu.Leaves {
				u.Leaves = append(u.Leaves, mustDecodeHex(leaf))
			}
			for _, role := range vu.Roles {
				r := SignerRole{Leaf: role.Leaf, Key: role.Key}
				copy(r.ScriptHash[:], mustDecodeHex(role.ScriptHash))
				u.Roles = append(u.Roles, r)
			}
			encoded, err := u.encode()
			require.NoError(t, err, v.Name)
			require.Equal(t, vu.Value, hex.EncodeToString(encoded), v.Name)
		}
	}
}

func parseXOnly(t *testing.T, s string) *btcec.PublicKey {
	t.Helper()
	key, err := schnorr.ParsePubKey(mustDecodeHex(s))
	require.NoError(t, err)
	return key
}
