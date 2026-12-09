package arkade

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	scriptlib "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// ArkFieldSignerUpgrade names the PSBT output field requesting a signer upgrade.
var ArkFieldSignerUpgrade = []byte("signerupgrade")

const (
	signerUpgradeVersion = 1
	// MaxSignerUpgradeBytes and MaxSignerUpgradeRoles bound the upgrades of
	// one transaction, which are validated before any VM budget applies.
	MaxSignerUpgradeBytes = 64 * 1024
	MaxSignerUpgradeRoles = 64
)

// SignerRole is the emulator key at index Key of the closure in leaf Leaf,
// tweaked with the arkade script hash ScriptHash.
type SignerRole struct {
	Leaf       int
	Key        int
	ScriptHash [32]byte
}

// SignerUpgrade lets covenants see an output paying To in Roles as the same
// output paying From. Leaves are its tapscripts, assembled as arkd does for
// VTXOs, under InternalKey.
type SignerUpgrade struct {
	From        *btcec.PublicKey
	To          *btcec.PublicKey
	InternalKey *btcec.PublicKey
	Leaves      [][]byte
	Roles       []SignerRole
}

// SignerStatus is the key status upgrades are checked against: Active is the
// only key approved for new outputs, Deprecated the keys it may replace.
type SignerStatus struct {
	Active     *btcec.PublicKey
	Deprecated []*btcec.PublicKey
}

// SetSignerUpgrade requests u for output outputIndex. txutils.SetArkPsbtField
// cannot be used: it writes input maps.
func SetSignerUpgrade(ptx *psbt.Packet, outputIndex int, u SignerUpgrade) error {
	if outputIndex < 0 || outputIndex >= len(ptx.Outputs) {
		return fmt.Errorf("output index %d out of range", outputIndex)
	}
	output := &ptx.Outputs[outputIndex]
	if slices.ContainsFunc(output.Unknowns, namesSignerUpgrade) {
		return fmt.Errorf("output %d already requests a signer upgrade", outputIndex)
	}
	value, err := u.encode()
	if err != nil {
		return err
	}
	output.Unknowns = append(output.Unknowns, &psbt.Unknown{
		Key: makeArkPsbtKey(ArkFieldSignerUpgrade), Value: value,
	})
	return nil
}

// HasSignerUpgradeField reports whether any map of ptx carries a signer upgrade field.
func HasSignerUpgradeField(ptx *psbt.Packet) bool {
	if ptx == nil {
		return false
	}
	if slices.ContainsFunc(ptx.Unknowns, namesSignerUpgrade) {
		return true
	}
	for _, input := range ptx.Inputs {
		if slices.ContainsFunc(input.Unknowns, namesSignerUpgrade) {
			return true
		}
	}
	for _, output := range ptx.Outputs {
		if slices.ContainsFunc(output.Unknowns, namesSignerUpgrade) {
			return true
		}
	}
	return false
}

// ProjectSignerUpgrades returns the transaction the covenants of ptx execute
// on: ptx.UnsignedTx itself when no output requests a signer upgrade,
// otherwise a copy whose upgraded outputs pay their deprecated signer. The
// copy is for the VM only; signatures, txids and broadcasts use ptx.UnsignedTx.
func ProjectSignerUpgrades(ptx *psbt.Packet, status *SignerStatus) (*wire.MsgTx, error) {
	upgrades, err := signerUpgrades(ptx)
	if err != nil {
		return nil, err
	}
	if upgrades == nil {
		return ptx.UnsignedTx, nil
	}
	if status == nil || status.Active == nil {
		return nil, fmt.Errorf("signer upgrades are not enabled")
	}
	if err := rejectFreshIssuance(ptx.UnsignedTx); err != nil {
		return nil, err
	}

	projected := ptx.UnsignedTx.Copy()
	for i, u := range upgrades {
		if u == nil {
			continue
		}
		if err := status.authorize(u.From, u.To); err != nil {
			return nil, fmt.Errorf("output %d: %w", i, err)
		}
		if err := u.agreesWith(ptx.Outputs[i]); err != nil {
			return nil, fmt.Errorf("output %d: %w", i, err)
		}
		script, err := u.project(ptx.UnsignedTx.TxOut[i].PkScript)
		if err != nil {
			return nil, fmt.Errorf("output %d: %w", i, err)
		}
		projected.TxOut[i].PkScript = script
	}
	return projected, nil
}

// signerUpgrades returns the upgrade of each output, or nil if no map names one.
func signerUpgrades(ptx *psbt.Packet) ([]*SignerUpgrade, error) {
	if ptx == nil || ptx.UnsignedTx == nil {
		return nil, fmt.Errorf("missing transaction")
	}
	if !HasSignerUpgradeField(ptx) {
		return nil, nil
	}
	if len(ptx.Outputs) != len(ptx.UnsignedTx.TxOut) {
		return nil, fmt.Errorf("malformed psbt: %d output maps for %d outputs",
			len(ptx.Outputs), len(ptx.UnsignedTx.TxOut))
	}
	if slices.ContainsFunc(ptx.Unknowns, namesSignerUpgrade) {
		return nil, fmt.Errorf("signer upgrade field in the global map, it belongs to an output map")
	}
	for i, input := range ptx.Inputs {
		if slices.ContainsFunc(input.Unknowns, namesSignerUpgrade) {
			return nil, fmt.Errorf("signer upgrade field in input %d, it belongs to an output map", i)
		}
	}

	upgrades := make([]*SignerUpgrade, len(ptx.Outputs))
	size, roles := 0, 0
	for i, output := range ptx.Outputs {
		for _, field := range output.Unknowns {
			if !namesSignerUpgrade(field) {
				continue
			}
			if !bytes.Equal(field.Key, makeArkPsbtKey(ArkFieldSignerUpgrade)) {
				return nil, fmt.Errorf("output %d: malformed signer upgrade key %x", i, field.Key)
			}
			if upgrades[i] != nil {
				return nil, fmt.Errorf("output %d: duplicate signer upgrade", i)
			}
			if size += len(field.Value); size > MaxSignerUpgradeBytes {
				return nil, fmt.Errorf("signer upgrades exceed %d bytes", MaxSignerUpgradeBytes)
			}
			u, err := decodeSignerUpgrade(field.Value)
			if err != nil {
				return nil, fmt.Errorf("output %d: invalid signer upgrade: %w", i, err)
			}
			if roles += len(u.Roles); roles > MaxSignerUpgradeRoles {
				return nil, fmt.Errorf("signer upgrades exceed %d roles", MaxSignerUpgradeRoles)
			}
			upgrades[i] = u
		}
	}
	return upgrades, nil
}

// namesSignerUpgrade also matches near misses, such as the bare name arkd's
// lenient decoders accept, so that they are rejected rather than ignored.
func namesSignerUpgrade(field *psbt.Unknown) bool {
	key := field.Key
	if len(key) > 0 && key[0] == txutils.ArkPsbtFieldKeyType {
		key = key[1:]
	}
	return bytes.HasPrefix(key, ArkFieldSignerUpgrade)
}

func (s *SignerStatus) authorize(from, to *btcec.PublicKey) error {
	switch {
	case sameXOnly(from, to):
		return fmt.Errorf("signer upgrade must change the signer")
	case !s.isDeprecated(from):
		return fmt.Errorf("signer %x is not a deprecated signer", schnorr.SerializePubKey(from))
	case !sameXOnly(to, s.Active) || s.isDeprecated(to):
		return fmt.Errorf("signer %x is not approved for new outputs", schnorr.SerializePubKey(to))
	}
	return nil
}

func (s *SignerStatus) isDeprecated(key *btcec.PublicKey) bool {
	return slices.ContainsFunc(s.Deprecated, func(d *btcec.PublicKey) bool { return sameXOnly(d, key) })
}

// project checks u renders actual and returns the script with From in Roles.
func (u *SignerUpgrade) project(actual []byte) ([]byte, error) {
	leaves := make([]txscript.TapLeaf, len(u.Leaves))
	for i, script := range u.Leaves {
		leaves[i] = txscript.NewBaseTapLeaf(script)
	}
	projected := slices.Clone(leaves)
	for start := 0; start < len(u.Roles); {
		leaf := u.Roles[start].Leaf
		end := start + 1
		for end < len(u.Roles) && u.Roles[end].Leaf == leaf {
			end++
		}
		script, err := substituteSigner(u.Leaves[leaf], u.Roles[start:end], u.To, u.From)
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", leaf, err)
		}
		projected[leaf] = txscript.NewBaseTapLeaf(script)
		start = end
	}

	rendered, err := taprootScript(u.InternalKey, leaves)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(rendered, actual) {
		return nil, fmt.Errorf("signer upgrade descriptor does not render the output script")
	}
	return taprootScript(u.InternalKey, projected)
}

// substituteSigner moves the roles of a leaf from signer to replacement.
func substituteSigner(leaf []byte, roles []SignerRole, signer, replacement *btcec.PublicKey) ([]byte, error) {
	closure, err := scriptlib.DecodeClosure(leaf)
	if err != nil {
		return nil, err
	}
	keys, err := closurePubKeys(closure)
	if err != nil {
		return nil, err
	}
	// a non-canonical encoding would re-encode differently, changing more than the role keys
	if canonical, err := closure.Script(); err != nil || !bytes.Equal(canonical, leaf) {
		return nil, fmt.Errorf("leaf is not a canonical closure")
	}
	for _, role := range roles {
		if role.Key >= len(keys) {
			return nil, fmt.Errorf("key %d out of range", role.Key)
		}
		if !sameXOnly(keys[role.Key], ComputeArkadeScriptPublicKey(signer, role.ScriptHash[:])) {
			return nil, fmt.Errorf("key %d is not the signer tweaked with script hash %x", role.Key, role.ScriptHash)
		}
		keys[role.Key] = ComputeArkadeScriptPublicKey(replacement, role.ScriptHash[:])
	}
	script, err := closure.Script()
	if err != nil {
		return nil, err
	}
	// the writes reach the script only while keys aliases the closure: check the bytes
	rendered, err := scriptlib.DecodeClosure(script)
	if err != nil {
		return nil, err
	}
	if renderedKeys, err := closurePubKeys(rendered); err != nil || !slices.EqualFunc(renderedKeys, keys, sameXOnly) {
		return nil, fmt.Errorf("leaf does not render the substituted keys")
	}
	return script, nil
}

func taprootScript(internalKey *btcec.PublicKey, leaves []txscript.TapLeaf) ([]byte, error) {
	root := txscript.AssembleTaprootScriptTree(leaves...).RootNode.TapHash()
	return txscript.PayToTaprootScript(txscript.ComputeTaprootOutputKey(internalKey, root[:]))
}

// agreesWith rejects BIP-371 output fields describing another output. Their
// depths are ignored: arkd's encoder does not write the depths it assembles.
func (u *SignerUpgrade) agreesWith(output psbt.POutput) error {
	if output.TaprootInternalKey != nil &&
		!bytes.Equal(output.TaprootInternalKey, schnorr.SerializePubKey(u.InternalKey)) {
		return fmt.Errorf("taproot internal key field does not match the signer upgrade")
	}
	if output.TaprootTapTree == nil {
		return nil // project still checks u renders the output script
	}
	tree, err := txutils.DecodeTapTree(output.TaprootTapTree)
	if err != nil {
		return fmt.Errorf("invalid taproot tree field: %w", err)
	}
	if !slices.EqualFunc(tree, u.Leaves, func(h string, leaf []byte) bool { return h == hex.EncodeToString(leaf) }) {
		return fmt.Errorf("taproot tree field does not match the signer upgrade")
	}
	return nil
}

// rejectFreshIssuance refuses fresh issuance, whose asset id derives from the
// txid and would differ between the evaluated and the actual transaction.
func rejectFreshIssuance(tx *wire.MsgTx) error {
	ext, err := extension.NewExtensionFromTx(tx)
	if errors.Is(err, extension.ErrExtensionNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to parse extension: %w", err)
	}
	for k, group := range ext.GetAssetPacket() {
		if group.AssetId == nil {
			return fmt.Errorf("asset group %d is a fresh issuance, which signer upgrades do not support", k)
		}
	}
	return nil
}

func (u SignerUpgrade) encode() ([]byte, error) {
	if err := u.validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteByte(signerUpgradeVersion)
	for _, key := range []*btcec.PublicKey{u.From, u.To, u.InternalKey} {
		buf.Write(schnorr.SerializePubKey(key))
	}
	_ = wire.WriteVarInt(&buf, 0, uint64(len(u.Leaves)))
	for _, leaf := range u.Leaves {
		_ = wire.WriteVarBytes(&buf, 0, leaf)
	}
	_ = wire.WriteVarInt(&buf, 0, uint64(len(u.Roles)))
	for _, role := range u.Roles {
		_ = wire.WriteVarInt(&buf, 0, uint64(role.Leaf))
		_ = wire.WriteVarInt(&buf, 0, uint64(role.Key))
		buf.Write(role.ScriptHash[:])
	}
	if buf.Len() > MaxSignerUpgradeBytes {
		return nil, fmt.Errorf("signer upgrade exceeds %d bytes", MaxSignerUpgradeBytes)
	}
	return buf.Bytes(), nil
}

func decodeSignerUpgrade(value []byte) (*SignerUpgrade, error) {
	r := bytes.NewReader(value)
	version, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if version != signerUpgradeVersion {
		return nil, fmt.Errorf("unsupported version %d", version)
	}
	var keys [3]*btcec.PublicKey
	for i := range keys {
		var raw [32]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return nil, err
		}
		if keys[i], err = schnorr.ParsePubKey(raw[:]); err != nil {
			return nil, err
		}
	}

	nLeaves, err := wire.ReadVarInt(r, 0)
	if err != nil {
		return nil, err
	}
	// every leaf takes at least its length byte
	if nLeaves > uint64(r.Len()) {
		return nil, fmt.Errorf("%d leaves exceed the field", nLeaves)
	}
	leaves := make([][]byte, nLeaves)
	for i := range leaves {
		if leaves[i], err = wire.ReadVarBytes(r, 0, txscript.MaxScriptSize, "leaf"); err != nil {
			return nil, err
		}
	}

	nRoles, err := wire.ReadVarInt(r, 0)
	if err != nil {
		return nil, err
	}
	if nRoles > MaxSignerUpgradeRoles {
		return nil, fmt.Errorf("%d roles exceed %d", nRoles, MaxSignerUpgradeRoles)
	}
	roles := make([]SignerRole, nRoles)
	for i := range roles {
		leaf, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, err
		}
		key, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, err
		}
		if leaf >= nLeaves || key > txscript.MaxScriptSize {
			return nil, fmt.Errorf("role %d out of range", i)
		}
		roles[i].Leaf, roles[i].Key = int(leaf), int(key)
		if _, err := io.ReadFull(r, roles[i].ScriptHash[:]); err != nil {
			return nil, err
		}
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%d trailing bytes", r.Len())
	}

	u := &SignerUpgrade{From: keys[0], To: keys[1], InternalKey: keys[2], Leaves: leaves, Roles: roles}
	if err := u.validate(); err != nil {
		return nil, err
	}
	return u, nil
}

// validate enforces the one encoding of an upgrade: roles are sorted and unique.
func (u SignerUpgrade) validate() error {
	if u.From == nil || u.To == nil || u.InternalKey == nil {
		return fmt.Errorf("missing key")
	}
	if len(u.Leaves) == 0 {
		return fmt.Errorf("no leaves")
	}
	for i, leaf := range u.Leaves {
		if len(leaf) == 0 || len(leaf) > txscript.MaxScriptSize {
			return fmt.Errorf("leaf %d has invalid size %d", i, len(leaf))
		}
	}
	if len(u.Roles) == 0 || len(u.Roles) > MaxSignerUpgradeRoles {
		return fmt.Errorf("invalid role count %d", len(u.Roles))
	}
	for i, role := range u.Roles {
		if role.Leaf < 0 || role.Leaf >= len(u.Leaves) || role.Key < 0 {
			return fmt.Errorf("role %d out of range", i)
		}
		if i > 0 {
			prev := u.Roles[i-1]
			if role.Leaf < prev.Leaf || (role.Leaf == prev.Leaf && role.Key <= prev.Key) {
				return fmt.Errorf("roles must be sorted by leaf then key, without duplicates")
			}
		}
		var scalar btcec.ModNScalar
		if overflow := scalar.SetBytes(&role.ScriptHash); overflow != 0 || scalar.IsZero() {
			return fmt.Errorf("role %d script hash is not a valid tweak", i)
		}
	}
	return nil
}

func sameXOnly(a, b *btcec.PublicKey) bool {
	return bytes.Equal(schnorr.SerializePubKey(a), schnorr.SerializePubKey(b))
}
