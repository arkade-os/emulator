package arkade

import (
	"math/big"

	gnarkbls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func ecAddBLS12381G1(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int, error) {
	p1, err := bls12381G1(x1, y1)
	if err != nil {
		return nil, nil, err
	}
	p2, err := bls12381G1(x2, y2)
	if err != nil {
		return nil, nil, err
	}
	var result gnarkbls12381.G1Affine
	result.Add(&p1, &p2)
	return result.X.BigInt(new(big.Int)), result.Y.BigInt(new(big.Int)), nil
}

func ecMulBLS12381G1(x, y, scalar *big.Int) (*big.Int, *big.Int, error) {
	point, err := bls12381SubgroupG1(x, y)
	if err != nil {
		return nil, nil, err
	}
	var result gnarkbls12381.G1Affine
	result.ScalarMultiplication(&point, scalar)
	return result.X.BigInt(new(big.Int)), result.Y.BigInt(new(big.Int)), nil
}

func bls12381G1(x, y *big.Int) (gnarkbls12381.G1Affine, error) {
	var point gnarkbls12381.G1Affine
	point.X.SetBigInt(x)
	point.Y.SetBigInt(y)
	if !point.IsOnCurve() {
		return point, errECPointOffCurve
	}
	return point, nil
}

func bls12381SubgroupG1(x, y *big.Int) (gnarkbls12381.G1Affine, error) {
	point, err := bls12381G1(x, y)
	if err != nil {
		return point, err
	}
	if !point.IsInSubGroup() {
		return point, errECG1NotInSubgroup
	}
	return point, nil
}

func bls12381SubgroupG2(pair ecPair) (gnarkbls12381.G2Affine, error) {
	var point gnarkbls12381.G2Affine
	point.X.A0.SetBigInt(pair.g2XC0)
	point.X.A1.SetBigInt(pair.g2XC1)
	point.Y.A0.SetBigInt(pair.g2YC0)
	point.Y.A1.SetBigInt(pair.g2YC1)
	if !point.IsOnCurve() {
		return point, errECPointOffCurve
	}
	if !point.IsInSubGroup() {
		return point, errECG2NotInSubgroup
	}
	return point, nil
}

func bls12381PairingCheck(pairs []ecPair) (bool, error) {
	g1s := make([]gnarkbls12381.G1Affine, len(pairs))
	g2s := make([]gnarkbls12381.G2Affine, len(pairs))
	for i, pair := range pairs {
		var err error
		if g1s[i], err = bls12381SubgroupG1(pair.g1X, pair.g1Y); err != nil {
			return false, err
		}
		if g2s[i], err = bls12381SubgroupG2(pair); err != nil {
			return false, err
		}
	}
	return gnarkbls12381.PairingCheck(g1s, g2s)
}
