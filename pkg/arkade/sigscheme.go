package arkade

import (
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
	schemeBLSMinPk
	schemeBLSMinSig
)

const (
	extPubKeyECDSASecp256k1 = 0x10
	extPubKeyECDSASecp256r1 = 0x11
	extPubKeyBLSMinPk       = 0x12
	extPubKeyBLSMinSig      = 0x13
)

// The Basic ciphersuites of
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature#section-4.2.1
const (
	blsMinPkDST  = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"
	blsMinSigDST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
)

var blsNegG1, blsNegG2 = negatedBLSGenerators()

type schemeKey struct {
	scheme       sigScheme
	secpPub      *btcec.PublicKey
	nistPub      *ecdsa.PublicKey
	blsMinPkPub  *bls12381.G1Affine
	blsMinSigPub *bls12381.G2Affine
}

func (vm *Engine) parseSigCheckPubKey(pkBytes []byte) (*schemeKey, error) {
	key, err := parseSchemePubKey(pkBytes)
	if err != nil {
		return nil, err
	}
	if key.scheme == schemeBLSMinPk || key.scheme == schemeBLSMinSig {
		if err := vm.chargeOpcode(OP_ECPAIRING, "OP_ECPAIRING"); err != nil {
			return nil, err
		}
	}
	return key, nil
}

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

	prefix, key := pkBytes[0], pkBytes[1:]
	switch {
	case prefix == extPubKeyECDSASecp256k1 && len(key) == 33:
		pk, err := secp.ParsePubKey(key)
		if err != nil {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid secp256k1 ecdsa pubkey")
		}
		return &schemeKey{scheme: schemeECDSASecp256k1, secpPub: pk}, nil

	case prefix == extPubKeyECDSASecp256r1 && len(key) == 33:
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

	case prefix == extPubKeyBLSMinPk && len(key) == bls12381.SizeOfG1AffineCompressed:
		var pk bls12381.G1Affine
		if !decodeBLSPoint(&pk, key, bls12381.SizeOfG1AffineCompressed) {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid bls12-381 min-pk pubkey")
		}
		return &schemeKey{scheme: schemeBLSMinPk, blsMinPkPub: &pk}, nil

	case prefix == extPubKeyBLSMinSig && len(key) == bls12381.SizeOfG2AffineCompressed:
		var pk bls12381.G2Affine
		if !decodeBLSPoint(&pk, key, bls12381.SizeOfG2AffineCompressed) {
			return nil, scriptError(txscript.ErrInvalidStackOperation,
				"invalid bls12-381 min-sig pubkey")
		}
		return &schemeKey{scheme: schemeBLSMinSig, blsMinSigPub: &pk}, nil

	default:
		return nil, scriptError(txscript.ErrDiscourageUpgradeablePubKeyType,
			"unsupported pubkey scheme")
	}
}

func (k *schemeKey) signatureSize() int {
	switch k.scheme {
	case schemeBLSMinPk:
		return bls12381.SizeOfG2AffineCompressed
	case schemeBLSMinSig:
		return bls12381.SizeOfG1AffineCompressed
	default:
		return schnorr.SignatureSize
	}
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

	case schemeBLSMinPk:
		return verifyBLSMinPk(k.blsMinPkPub, msg, sig)

	case schemeBLSMinSig:
		return verifyBLSMinSig(k.blsMinSigPub, msg, sig)
	}
	return false
}

func verifyBLSMinPk(pub *bls12381.G1Affine, msg, sigBytes []byte) bool {
	var sig bls12381.G2Affine
	if !decodeBLSPoint(&sig, sigBytes, bls12381.SizeOfG2AffineCompressed) {
		return false
	}
	hashed, err := bls12381.HashToG2(msg, []byte(blsMinPkDST))
	if err != nil {
		return false
	}
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{*pub, blsNegG1},
		[]bls12381.G2Affine{hashed, sig},
	)
	return err == nil && valid
}

func verifyBLSMinSig(pub *bls12381.G2Affine, msg, sigBytes []byte) bool {
	var sig bls12381.G1Affine
	if !decodeBLSPoint(&sig, sigBytes, bls12381.SizeOfG1AffineCompressed) {
		return false
	}
	hashed, err := bls12381.HashToG1(msg, []byte(blsMinSigDST))
	if err != nil {
		return false
	}
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{hashed, sig},
		[]bls12381.G2Affine{*pub, blsNegG2},
	)
	return err == nil && valid
}

func decodeBLSPoint(p interface {
	SetBytes([]byte) (int, error)
	IsInfinity() bool
}, b []byte, compressedSize int) bool {
	if len(b) != compressedSize {
		return false
	}
	_, err := p.SetBytes(b)
	return err == nil && !p.IsInfinity()
}

func negatedBLSGenerators() (bls12381.G1Affine, bls12381.G2Affine) {
	_, _, g1, g2 := bls12381.Generators()
	g1.Neg(&g1)
	g2.Neg(&g2)
	return g1, g2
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
