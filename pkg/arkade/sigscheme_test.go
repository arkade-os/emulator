package arkade

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/require"
)

func TestSigSchemeParsePubKey(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		key, err := parseSchemePubKey(fixture.newSigner(t).pubKey)
		require.NoError(t, err)
		require.Equal(t, fixture.scheme, key.scheme)
	})
}

func TestSigSchemeCheckSigFromStack(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer, other := fixture.newSigner(t), fixture.newSigner(t)
		sig := signer.sign(t, sigTestMessage)
		require.NoError(t, csfsLeaf(t, signer.pubKey, sigTestMessage, sig))

		for name, test := range map[string]struct{ key, msg, sig []byte }{
			"wrong_message":         {signer.pubKey, sha256Bytes(sigTestMessage), sig},
			"wrong_key":             {other.pubKey, sigTestMessage, sig},
			"flipped_signature":     {signer.pubKey, sigTestMessage, flipLastByte(sig)},
			"short_signature":       {signer.pubKey, sigTestMessage, sig[:len(sig)-1]},
			"trailing_sighash_byte": {signer.pubKey, sigTestMessage, append(bytes.Clone(sig), byte(txscript.SigHashAll))},
		} {
			t.Run(name, func(t *testing.T) {
				require.Error(t, csfsLeaf(t, test.key, test.msg, test.sig))
			})
		}
	})
}

func TestSigSchemeMessageLength(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer := fixture.newSigner(t)
		msg := append(bytes.Clone(sigTestMessage), 0)
		if fixture.digestOnly {
			sig := signer.sign(t, sigTestMessage)
			require.Error(t, csfsLeaf(t, signer.pubKey, msg, sig))
			return
		}
		require.NoError(t, csfsLeaf(t, signer.pubKey, msg, signer.sign(t, msg)))
	})
}

func TestSigSchemeTransactionOpcodes(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer, other := fixture.newSigner(t), fixture.newSigner(t)
		for _, test := range []struct {
			name     string
			op       byte
			signer   sigSigner
			hashType txscript.SigHashType
			suffix   []byte
			wantErr  txscript.ErrorCode
		}{
			{"checksig_default", OP_CHECKSIG, signer, txscript.SigHashDefault, nil, noScriptError},
			{"checksig_all", OP_CHECKSIG, signer, txscript.SigHashAll, []byte{byte(txscript.SigHashAll)}, noScriptError},
			{"checksig_explicit_default", OP_CHECKSIG, signer, txscript.SigHashDefault, []byte{0}, txscript.ErrInvalidTaprootSigLen},
			{"checksig_wrong_key", OP_CHECKSIG, other, txscript.SigHashDefault, nil, txscript.ErrNullFail},
			{"checksigverify", OP_CHECKSIGVERIFY, signer, txscript.SigHashDefault, nil, noScriptError},
			{"checksigadd", OP_CHECKSIGADD, signer, txscript.SigHashDefault, nil, noScriptError},
		} {
			t.Run(test.name, func(t *testing.T) {
				builder := txscript.NewScriptBuilder()
				if test.op == OP_CHECKSIGADD {
					builder.AddInt64(2)
				}
				builder.AddData(signer.pubKey).AddOp(test.op)
				switch test.op {
				case OP_CHECKSIGVERIFY:
					builder.AddOp(OP_TRUE)
				case OP_CHECKSIGADD:
					builder.AddInt64(3).AddOp(OP_NUMEQUAL)
				}
				leaf, err := builder.Script()
				require.NoError(t, err)
				engine := runTapscriptLeaf(t, leaf, wire.TxWitness{nil}, 2_000_000)
				digest := arkadeDigest(t, &engine.tx, 0, engine.prevOutFetcher, leaf, test.hashType)
				engine.SetStack(wire.TxWitness{append(test.signer.sign(t, digest), test.suffix...)})

				err = engine.Execute()
				if test.wantErr == noScriptError {
					require.NoError(t, err)
					return
				}
				var scriptErr txscript.Error
				require.ErrorAs(t, err, &scriptErr)
				require.Equal(t, test.wantErr, scriptErr.ErrorCode)
			})
		}
	})
}

func TestSigSchemeInvalidKeys(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer := fixture.newSigner(t)
		sig := signer.sign(t, sigTestMessage)
		for name, key := range fixture.invalidKeys(t, signer.pubKey) {
			t.Run(name, func(t *testing.T) {
				_, err := parseSchemePubKey(key)
				require.Error(t, err)
				require.Error(t, csfsLeaf(t, key, sigTestMessage, sig))
			})
		}
	})
}

func TestSigSchemeInvalidSignatures(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer := fixture.newSigner(t)
		for name, sig := range fixture.invalidSigs(t, signer.sign(t, sigTestMessage)) {
			t.Run(name, func(t *testing.T) {
				require.Error(t, csfsLeaf(t, signer.pubKey, sigTestMessage, sig))
			})
		}
	})
}

func TestSigSchemeVectors(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		for _, vector := range fixture.vectors {
			t.Run(vector.name, func(t *testing.T) {
				require.NoError(t, csfsLeaf(t, vector.key, vector.msg, vector.sig))
			})
		}
	})
}

func TestSigSchemePairingBudget(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer := fixture.newSigner(t)
		vm := newTapscriptOpcodeEngine(t)
		for range DefaultComputeLimits()[OP_ECPAIRING] {
			vm.SetStack(pairingFalseVectors())
			require.NoError(t, invokeOpcodeWithData(OP_ECPAIRING, nil, vm))
		}

		vm.SetStack([][]byte{nil, sigTestMessage, signer.pubKey})
		require.NoError(t, invokeOpcodeWithData(OP_CHECKSIGFROMSTACK, nil, vm))
		require.Equal(t, [][]byte{{}}, vm.GetStack())

		vm.SetStack([][]byte{signer.sign(t, sigTestMessage), sigTestMessage, signer.pubKey})
		err := invokeOpcodeWithData(OP_CHECKSIGFROMSTACK, nil, vm)
		if !fixture.chargesPairing {
			require.NoError(t, err)
			return
		}
		requireScriptErrorCode(t, err, txscript.ErrScriptTooBig)
		require.ErrorContains(t, err, "OP_ECPAIRING exceeded execution limit")
	})
}

func TestSigSchemeRequestPairingBudget(t *testing.T) {
	forEachSigScheme(t, func(t *testing.T, fixture sigSchemeFixture) {
		signer := fixture.newSigner(t)
		sig := signer.sign(t, sigTestMessage)
		budget := NewComputeBudgetWithLimits(ComputeLimits{OP_ECPAIRING: 1})
		run := func() error {
			vm := newTapscriptOpcodeEngine(t)
			WithComputeBudget(budget)(vm)
			vm.SetStack([][]byte{sig, sigTestMessage, signer.pubKey})
			return invokeOpcodeWithData(OP_CHECKSIGFROMSTACK, nil, vm)
		}

		require.NoError(t, run())
		err := run()
		if !fixture.chargesPairing {
			require.NoError(t, err)
			return
		}
		requireScriptErrorCode(t, err, txscript.ErrScriptTooBig)
		require.ErrorContains(t, err, "OP_ECPAIRING exceeded request execution limit")
	})
}

func TestParseSchemePubKeyRejectsUnknownEncodings(t *testing.T) {
	t.Parallel()
	k1Key := offCurveCompressedKey(extPubKeyECDSASecp256k1)
	for _, test := range []struct {
		name string
		key  []byte
		want txscript.ErrorCode
	}{
		{"empty", nil, txscript.ErrTaprootPubkeyIsEmpty},
		{"reserved_prefix", append([]byte{0x00}, bytes.Repeat([]byte{0x01}, 32)...), txscript.ErrDiscourageUpgradeablePubKeyType},
		{"unknown_prefix", append([]byte{0x20}, k1Key[1:]...), txscript.ErrDiscourageUpgradeablePubKeyType},
		{"known_prefix_wrong_length", k1Key[:21], txscript.ErrDiscourageUpgradeablePubKeyType},
		{"bls_min_pk_prefix_with_min_sig_length", tagged(extPubKeyBLSMinPk, make([]byte, bls12381.SizeOfG2AffineCompressed)),
			txscript.ErrDiscourageUpgradeablePubKeyType},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseSchemePubKey(test.key)
			requireScriptErrorCode(t, err, test.want)
		})
	}
}

type sigSchemeFixture struct {
	name           string
	scheme         sigScheme
	newSigner      func(t *testing.T) sigSigner
	digestOnly     bool
	chargesPairing bool
	invalidKeys    func(t *testing.T, valid []byte) map[string][]byte
	invalidSigs    func(t *testing.T, valid []byte) map[string][]byte
	vectors        []sigVector
}

type sigSigner struct {
	pubKey []byte
	sign   func(t *testing.T, msg []byte) []byte
}

type sigVector struct {
	name          string
	key, msg, sig []byte
}

const noScriptError txscript.ErrorCode = -1

var sigTestMessage = sha256Bytes([]byte("arkade signature scheme test"))

func sigSchemeFixtures() []sigSchemeFixture {
	return []sigSchemeFixture{
		{
			name:       "schnorr_secp256k1",
			scheme:     schemeSchnorrSecp256k1,
			newSigner:  newSchnorrSigner,
			digestOnly: true,
			invalidKeys: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"x_above_field": bytes.Repeat([]byte{0xff}, 32)}
			},
			invalidSigs: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"s_above_order": overwrite(valid, 32, bytes.Repeat([]byte{0xff}, 32))}
			},
		},
		{
			name:       "ecdsa_secp256k1",
			scheme:     schemeECDSASecp256k1,
			newSigner:  newECDSASecp256k1Signer,
			digestOnly: true,
			invalidKeys: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"x_above_field": offCurveCompressedKey(extPubKeyECDSASecp256k1)}
			},
			invalidSigs: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"high_s": highS(valid, btcec.S256().N)}
			},
		},
		{
			name:       "ecdsa_secp256r1",
			scheme:     schemeECDSASecp256r1,
			newSigner:  newECDSASecp256r1Signer,
			digestOnly: true,
			invalidKeys: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"x_above_field": offCurveCompressedKey(extPubKeyECDSASecp256r1)}
			},
			invalidSigs: func(t *testing.T, valid []byte) map[string][]byte {
				return map[string][]byte{"high_s": highS(valid, elliptic.P256().Params().N)}
			},
		},
		{
			name:           "bls12381_min_pk",
			scheme:         schemeBLSMinPk,
			newSigner:      newBLSMinPkSigner,
			chargesPairing: true,
			invalidKeys: func(t *testing.T, valid []byte) map[string][]byte {
				g1, _ := blsPointsOutsideSubgroup(t)
				infinity, outside := new(bls12381.G1Affine).Bytes(), g1.Bytes()
				return blsMalformedEncodings(valid, 1, tagged(extPubKeyBLSMinPk, infinity[:]), tagged(extPubKeyBLSMinPk, outside[:]))
			},
			invalidSigs: func(t *testing.T, valid []byte) map[string][]byte {
				_, g2 := blsPointsOutsideSubgroup(t)
				infinity, outside := new(bls12381.G2Affine).Bytes(), g2.Bytes()
				return blsMalformedEncodings(valid, 0, infinity[:], outside[:])
			},
			vectors: []sigVector{{
				name: "noble_secret_7",
				key: mustDecodeHex("12" +
					"b928f3beb93519eecf0145da903b40a4c97dca00b21f12ac0df3be9116ef2ef27b2ae6bcd4c5bc2d54ef5a70627efcb7"),
				msg: []byte("arkade-bls-basic-vector"),
				sig: mustDecodeHex("82c8f402d8c79fbf3c3e656a5c1f1d91b9745bb3d66b4beb45d4ca6db6604d944e9a26aeda51c6bdd37543012c90135114" +
					"e4c7bb7ed61885ad5467cd3609acd67992005170ccf49cac298d3c6fa936e76d52f329d3d07fca271382a72957dbb0"),
			}},
		},
		{
			name:           "bls12381_min_sig",
			scheme:         schemeBLSMinSig,
			newSigner:      newBLSMinSigSigner,
			chargesPairing: true,
			invalidKeys: func(t *testing.T, valid []byte) map[string][]byte {
				_, g2 := blsPointsOutsideSubgroup(t)
				infinity, outside := new(bls12381.G2Affine).Bytes(), g2.Bytes()
				return blsMalformedEncodings(valid, 1, tagged(extPubKeyBLSMinSig, infinity[:]), tagged(extPubKeyBLSMinSig, outside[:]))
			},
			invalidSigs: func(t *testing.T, valid []byte) map[string][]byte {
				g1, _ := blsPointsOutsideSubgroup(t)
				infinity, outside := new(bls12381.G1Affine).Bytes(), g1.Bytes()
				return blsMalformedEncodings(valid, 0, infinity[:], outside[:])
			},
			vectors: []sigVector{{
				name: "drand_quicknet_round_34609143",
				key: mustDecodeHex("13" +
					"83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1f" +
					"ec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"),
				msg: sha256Bytes(binary.BigEndian.AppendUint64(nil, 34609143)),
				sig: mustDecodeHex("a0c66a0573be9bb727000e0081cc4ddf2757c09f37def36ca0f35eb4d71198bdbf51e9b12a919087758cb7d38080e980"),
			}},
		},
	}
}

func forEachSigScheme(t *testing.T, test func(t *testing.T, fixture sigSchemeFixture)) {
	for _, fixture := range sigSchemeFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			t.Parallel()
			test(t, fixture)
		})
	}
}

func newSchnorrSigner(t *testing.T) sigSigner {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	return sigSigner{
		pubKey: schnorr.SerializePubKey(priv.PubKey()),
		sign: func(t *testing.T, msg []byte) []byte {
			sig, err := schnorr.Sign(priv, msg)
			require.NoError(t, err)
			return sig.Serialize()
		},
	}
}

func newECDSASecp256k1Signer(t *testing.T) sigSigner {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	return sigSigner{
		pubKey: tagged(extPubKeyECDSASecp256k1, priv.PubKey().SerializeCompressed()),
		sign: func(t *testing.T, msg []byte) []byte {
			sig := btcecdsa.Sign(priv, msg)
			r, s := sig.R(), sig.S()
			rBytes, sBytes := r.Bytes(), s.Bytes()
			return append(rBytes[:], sBytes[:]...)
		},
	}
}

func newECDSASecp256r1Signer(t *testing.T) sigSigner {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uncompressed, err := priv.PublicKey.Bytes()
	require.NoError(t, err)
	x, y := new(big.Int).SetBytes(uncompressed[1:33]), new(big.Int).SetBytes(uncompressed[33:])
	return sigSigner{
		pubKey: tagged(extPubKeyECDSASecp256r1, elliptic.MarshalCompressed(elliptic.P256(), x, y)),
		sign: func(t *testing.T, msg []byte) []byte {
			r, s, err := ecdsa.Sign(rand.Reader, priv, msg)
			require.NoError(t, err)
			n := elliptic.P256().Params().N
			if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
				s.Sub(n, s)
			}
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			return sig
		},
	}
}

func newBLSMinPkSigner(t *testing.T) sigSigner {
	secret := randomBLSSecret(t)
	var pub bls12381.G1Affine
	pubBytes := pub.ScalarMultiplicationBase(secret).Bytes()
	return sigSigner{
		pubKey: tagged(extPubKeyBLSMinPk, pubBytes[:]),
		sign: func(t *testing.T, msg []byte) []byte {
			hash, err := bls12381.HashToG2(msg, []byte(blsMinPkDST))
			require.NoError(t, err)
			sig := hash.ScalarMultiplication(&hash, secret).Bytes()
			return sig[:]
		},
	}
}

func newBLSMinSigSigner(t *testing.T) sigSigner {
	secret := randomBLSSecret(t)
	var pub bls12381.G2Affine
	pubBytes := pub.ScalarMultiplicationBase(secret).Bytes()
	return sigSigner{
		pubKey: tagged(extPubKeyBLSMinSig, pubBytes[:]),
		sign: func(t *testing.T, msg []byte) []byte {
			hash, err := bls12381.HashToG1(msg, []byte(blsMinSigDST))
			require.NoError(t, err)
			sig := hash.ScalarMultiplication(&hash, secret).Bytes()
			return sig[:]
		},
	}
}

func randomBLSSecret(t *testing.T) *big.Int {
	secret, err := rand.Int(rand.Reader, fr.Modulus())
	require.NoError(t, err)
	return secret
}

func blsMalformedEncodings(valid []byte, pointOffset int, infinity, outsideSubgroup []byte) map[string][]byte {
	uncompressed := bytes.Clone(valid)
	uncompressed[pointOffset] &^= 0x80
	aboveModulus := overwrite(valid, pointOffset, append([]byte{0x9f}, bytes.Repeat([]byte{0xff}, 47)...))
	return map[string][]byte{
		"uncompressed":           uncompressed,
		"coordinate_above_field": aboveModulus,
		"infinity":               infinity,
		"outside_subgroup":       outsideSubgroup,
	}
}

func offCurveCompressedKey(prefix byte) []byte {
	return append([]byte{prefix, 0x02}, bytes.Repeat([]byte{0xff}, 32)...)
}

func highS(sig []byte, order *big.Int) []byte {
	s := new(big.Int).SetBytes(sig[32:])
	return overwrite(sig, 32, new(big.Int).Sub(order, s).FillBytes(make([]byte, 32)))
}

func overwrite(b []byte, at int, with []byte) []byte {
	b = bytes.Clone(b)
	copy(b[at:], with)
	return b
}

func flipLastByte(b []byte) []byte {
	b = bytes.Clone(b)
	b[len(b)-1] ^= 0x01
	return b
}

func tagged(prefix byte, key []byte) []byte {
	return append([]byte{prefix}, key...)
}

func csfsLeaf(t *testing.T, pubKey, msg, sig []byte) error {
	t.Helper()
	leaf, err := txscript.NewScriptBuilder().AddOp(OP_CHECKSIGFROMSTACK).Script()
	require.NoError(t, err)
	engine := runTapscriptLeaf(t, leaf, wire.TxWitness{sig, msg, pubKey}, 1_000_000)
	return engine.Execute()
}

func newTapscriptOpcodeEngine(t *testing.T) *Engine {
	t.Helper()
	vm, err := newOpcodeEngine(buildOpcodeWorld(), 0)
	require.NoError(t, err)
	vm.taprootCtx = newTaprootExecutionCtxForLeaf(txscript.NewBaseTapLeaf([]byte{OP_TRUE}))
	return vm
}
