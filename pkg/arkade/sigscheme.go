package arkade

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type sigScheme uint8

const (
	schemeSchnorrSecp256k1 sigScheme = iota
	schemeECDSASecp256k1
	schemeECDSASecp256r1
	schemeBLS12381
	schemeBLS12381G1Signature
)

const (
	extPubKeyECDSASecp256k1      = 0x10
	extPubKeyECDSASecp256r1      = 0x11
	extPubKeyBLS12381            = 0x12
	extPubKeyBLS12381G1Signature = 0x13
)

const (
	bls12381SignatureDST   = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"
	bls12381G1SignatureDST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
)

type schemeKey struct {
	scheme   sigScheme
	secpPub  *btcec.PublicKey
	nistPub  *ecdsa.PublicKey
	blsPub   *bls12381.G1Affine
	blsG2Pub *bls12381.G2Affine
}

func isBLS12381PubKey(pkBytes []byte) bool {
	return len(pkBytes) == 1+bls12381.SizeOfG1AffineCompressed && pkBytes[0] == extPubKeyBLS12381
}

func isBLS12381G1SignaturePubKey(pkBytes []byte) bool {
	return len(pkBytes) == 1+bls12381.SizeOfG2AffineCompressed && pkBytes[0] == extPubKeyBLS12381G1Signature
}

func (vm *Engine) parseSigCheckPubKey(pkBytes []byte) (*schemeKey, error) {
	if isBLS12381PubKey(pkBytes) || isBLS12381G1SignaturePubKey(pkBytes) {
		if err := vm.chargeOpcode(OP_ECPAIRING, "OP_ECPAIRING"); err != nil {
			return nil, err
		}
	}
	return parseSchemePubKey(pkBytes)
}

// parseSchemePubKey keeps legacy 32-byte x-only keys as Schnorr/secp256k1 and
// uses one-byte prefixes for extended ECDSA and BLS keys.
func parseSchemePubKey(pkBytes []byte) (*schemeKey, error) {
	if len(pkBytes) == 0 {
		return nil, scriptError(txscript.ErrTaprootPubkeyIsEmpty, "")
	}

	if len(pkBytes) == 32 {
		pk, err := schnorr.ParsePubKey(pkBytes)
		if err != nil {
			return nil, err
		}
		return &schemeKey{scheme: schemeSchnorrSecp256k1, secpPub: pk}, nil
	}

	prefix := pkBytes[0]
	key := pkBytes[1:]

	if isBLS12381PubKey(pkBytes) {
		var pk bls12381.G1Affine
		if _, err := pk.SetBytes(key); err != nil || pk.IsInfinity() {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid BLS12-381 pubkey")
		}
		return &schemeKey{scheme: schemeBLS12381, blsPub: &pk}, nil
	}

	if isBLS12381G1SignaturePubKey(pkBytes) {
		var pk bls12381.G2Affine
		if _, err := pk.SetBytes(key); err != nil || pk.IsInfinity() {
			return nil, scriptError(txscript.ErrInvalidStackOperation, "invalid BLS12-381 G2 pubkey")
		}
		canonical := pk.Bytes()
		if !bytes.Equal(key, canonical[:]) {
			return nil, scriptError(txscript.ErrInvalidStackOperation, "noncanonical BLS12-381 G2 pubkey")
		}
		return &schemeKey{scheme: schemeBLS12381G1Signature, blsG2Pub: &pk}, nil
	}

	if len(key) != 33 {
		return nil, scriptError(txscript.ErrDiscourageUpgradeablePubKeyType,
			"unsupported pubkey scheme")
	}

	switch prefix {
	case extPubKeyECDSASecp256k1:
		pk, err := secp.ParsePubKey(key)
		if err != nil {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid secp256k1 ecdsa pubkey")
		}
		return &schemeKey{scheme: schemeECDSASecp256k1, secpPub: pk}, nil

	case extPubKeyECDSASecp256r1:
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), key)
		if x == nil {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid secp256r1 ecdsa pubkey")
		}
		// ecdsa.ParseUncompressedPublicKey avoids constructing PublicKey via
		// deprecated X/Y fields while still accepting compressed stack keys.
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		x.FillBytes(uncompressed[1:33])
		y.FillBytes(uncompressed[33:65])
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
		if err != nil {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid secp256r1 ecdsa pubkey")
		}
		return &schemeKey{scheme: schemeECDSASecp256r1, nistPub: pk}, nil

	default:
		return nil, scriptError(txscript.ErrDiscourageUpgradeablePubKeyType,
			"unsupported pubkey scheme")
	}
}

func (k *schemeKey) signatureSize() int {
	switch k.scheme {
	case schemeBLS12381:
		return bls12381.SizeOfG2AffineCompressed
	case schemeBLS12381G1Signature:
		return bls12381.SizeOfG1AffineCompressed
	}
	return schnorr.SignatureSize
}

func (k *schemeKey) verify(msg, sig []byte) bool {
	switch k.scheme {
	case schemeSchnorrSecp256k1:
		parsed, err := schnorr.ParseSignature(sig)
		if err != nil {
			return false
		}
		return parsed.Verify(msg, k.secpPub)

	case schemeECDSASecp256k1:
		if len(msg) != 32 || len(sig) != 64 {
			return false
		}
		return verifyECDSASecp256k1(k.secpPub, msg, sig)

	case schemeECDSASecp256r1:
		if len(msg) != 32 || len(sig) != 64 {
			return false
		}
		return verifyECDSASecp256r1(k.nistPub, msg, sig)

	case schemeBLS12381:
		return verifyBLS12381(k.blsPub, msg, sig)
	case schemeBLS12381G1Signature:
		return verifyBLS12381G1Signature(k.blsG2Pub, msg, sig)
	}
	return false
}

func verifyBLS12381(pub *bls12381.G1Affine, msg, sig []byte) bool {
	if len(sig) != bls12381.SizeOfG2AffineCompressed {
		return false
	}
	var signature bls12381.G2Affine
	if _, err := signature.SetBytes(sig); err != nil || signature.IsInfinity() {
		return false
	}
	hashedMessage, err := bls12381.HashToG2(msg, []byte(bls12381SignatureDST))
	if err != nil {
		return false
	}
	_, _, generator, _ := bls12381.Generators()
	generator.Neg(&generator)
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{*pub, generator},
		[]bls12381.G2Affine{hashedMessage, signature},
	)
	return err == nil && valid
}

func verifyBLS12381G1Signature(pub *bls12381.G2Affine, msg, sig []byte) bool {
	if len(sig) != bls12381.SizeOfG1AffineCompressed {
		return false
	}
	var signature bls12381.G1Affine
	if _, err := signature.SetBytes(sig); err != nil || signature.IsInfinity() {
		return false
	}
	canonical := signature.Bytes()
	if !bytes.Equal(sig, canonical[:]) {
		return false
	}
	hashedMessage, err := bls12381.HashToG1(msg, []byte(bls12381G1SignatureDST))
	if err != nil {
		return false
	}
	_, _, _, generator := bls12381.Generators()
	generator.Neg(&generator)
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{hashedMessage, signature},
		[]bls12381.G2Affine{*pub, generator},
	)
	return err == nil && valid
}

func verifyECDSASecp256k1(pub *btcec.PublicKey, msg, sig []byte) bool {
	var r, s secp.ModNScalar
	if r.SetByteSlice(sig[:32]) || r.IsZero() {
		return false
	}
	if s.SetByteSlice(sig[32:]) || s.IsZero() {
		return false
	}
	if s.IsOverHalfOrder() {
		return false
	}
	return btcecdsa.NewSignature(&r, &s).Verify(msg, pub)
}

func verifyECDSASecp256r1(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	n := elliptic.P256().Params().N
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return false
	}
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		return false
	}
	return ecdsa.Verify(pub, msg, r, s)
}
