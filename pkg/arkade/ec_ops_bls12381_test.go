package arkade

import (
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/hash_to_curve"
	"github.com/stretchr/testify/require"
)

func TestBLS12381Arithmetic(t *testing.T) {
	_, _, g1, _ := bls12381.Generators()
	point := bls12381TestStack(&g1.X, &g1.Y)
	require.EqualValues(t, 3, CurveBLS12381)
	curve := bnBytesUint(uint64(CurveBLS12381))

	// EIP-2537's G1 doubling test vector.
	expectedX, ok := new(big.Int).SetString("0572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", 16)
	require.True(t, ok)
	expectedY, ok := new(big.Int).SetString("166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28", 16)
	require.True(t, ok)
	doubled := [][]byte{bnBytes(expectedX), bnBytes(expectedY)}
	var inverse fp.Element
	inverse.Neg(&g1.Y)
	lastScalar := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))

	cases := []struct {
		name    string
		opcode  byte
		stack   [][]byte
		want    [][]byte
		failure string
	}{
		{"add", OP_ECADD, [][]byte{point[0], point[1], point[0], point[1], curve}, doubled, ""},
		{"add_infinity", OP_ECADD, [][]byte{point[0], point[1], nil, nil, curve}, point, ""},
		{"mul", OP_ECMUL, [][]byte{point[0], point[1], bnBytesUint(2), curve}, doubled, ""},
		{"mul_zero", OP_ECMUL, [][]byte{point[0], point[1], nil, curve}, [][]byte{nil, nil}, ""},
		{"mul_max_scalar", OP_ECMUL, [][]byte{point[0], point[1], bnBytes(lastScalar), curve},
			bls12381TestStack(&g1.X, &inverse), ""},
		{"add_off_curve", OP_ECADD, [][]byte{point[0], point[1], bnBytesUint(1), bnBytesUint(1), curve}, nil, "not on curve"},
		{"add_on_curve_outside_subgroup", OP_ECADD, [][]byte{nil, bnBytesUint(2), nil, bnBytesUint(2), curve},
			[][]byte{nil, bnBytes(new(big.Int).Sub(fp.Modulus(), big.NewInt(2)))}, ""},
		{"mul_out_of_subgroup", OP_ECMUL, [][]byte{nil, bnBytesUint(2), bnBytesUint(1), curve}, nil, "subgroup"},
		{"mul_scalar_at_order", OP_ECMUL, [][]byte{point[0], point[1], bnBytes(fr.Modulus()), curve}, nil, "group order"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := newOpcodeEngine(buildOpcodeWorld(), 0)
			require.NoError(t, err)
			vm.SetStack(tc.stack)
			err = invokeOpcodeWithData(tc.opcode, nil, vm)
			if tc.failure != "" {
				requireScriptErrorCode(t, err, txscript.ErrInvalidStackOperation)
				require.ErrorContains(t, err, tc.failure)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, vm.GetStack())
		})
	}
}

func TestBLS12381Pairing(t *testing.T) {
	_, _, g1, g2 := bls12381.Generators()
	curve := bnBytesUint(uint64(CurveBLS12381))
	var negY fp.Element
	negY.Neg(&g1.Y)
	pair := bls12381TestStack(&g1.X, &g1.Y, &g2.X.A1, &g2.X.A0, &g2.Y.A1, &g2.Y.A0)
	inversePair := bls12381TestStack(&g1.X, &negY, &g2.X.A1, &g2.X.A0, &g2.Y.A1, &g2.Y.A0)
	_, wrongSubgroup := blsPointsOutsideSubgroup(t)
	wrongSubgroupPair := bls12381TestStack(
		&g1.X, &g1.Y, &wrongSubgroup.X.A1, &wrongSubgroup.X.A0, &wrongSubgroup.Y.A1, &wrongSubgroup.Y.A0,
	)
	var fullProduct [][]byte
	for range maxECPairingCount / 2 {
		fullProduct = append(fullProduct, pair...)
		fullProduct = append(fullProduct, inversePair...)
	}

	cases := []struct {
		name    string
		pairs   [][]byte
		count   uint64
		want    [][]byte
		failure string
	}{
		{"identity_at_pair_cap", fullProduct, maxECPairingCount, [][]byte{{1}}, ""},
		{"non_identity", pair, 1, [][]byte{nil}, ""},
		{"g2_infinity", [][]byte{pair[0], pair[1], nil, nil, nil, nil}, 1, [][]byte{{1}}, ""},
		{"g1_out_of_subgroup", append([][]byte{nil, bnBytesUint(2)}, pair[2:]...), 1, nil, "subgroup"},
		{"g2_out_of_subgroup", wrongSubgroupPair, 1, nil, "subgroup"},
		{"coordinate_at_modulus", append([][]byte{bnBytes(fp.Modulus())}, pair[1:]...), 1, nil, "field modulus"},
		{"empty_product", nil, 0, nil, "at least 1"},
		{"above_pair_cap", nil, maxECPairingCount + 1, nil, "exceeds max"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := newOpcodeEngine(buildOpcodeWorld(), 0)
			require.NoError(t, err)
			vm.SetStack(append(tc.pairs, bnBytesUint(tc.count), curve))
			err = invokeOpcodeWithData(OP_ECPAIRING, nil, vm)
			if tc.failure != "" {
				requireScriptErrorCode(t, err, txscript.ErrInvalidStackOperation)
				require.ErrorContains(t, err, tc.failure)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, vm.GetStack())
		})
	}
}

func blsPointsOutsideSubgroup(t *testing.T) (bls12381.G1Affine, bls12381.G2Affine) {
	t.Helper()
	var g1 bls12381.G1Affine
	g1.Y.SetUint64(2)
	_, _, _, generator := bls12381.Generators()
	g2 := bls12381.MapToCurve2(&generator.X)
	hash_to_curve.G2Isogeny(&g2.X, &g2.Y)
	for _, point := range []interface {
		IsOnCurve() bool
		IsInSubGroup() bool
	}{&g1, &g2} {
		require.True(t, point.IsOnCurve())
		require.False(t, point.IsInSubGroup())
	}
	return g1, g2
}

func bls12381TestStack(coords ...*fp.Element) [][]byte {
	stack := make([][]byte, len(coords))
	for i, coord := range coords {
		stack[i] = bnBytes(coord.BigInt(new(big.Int)))
	}
	return stack
}
