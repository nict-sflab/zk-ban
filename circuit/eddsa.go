package circuit

import (
	"fmt"
	"math/big"

	"github.com/akakou/zk-ban/snark"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type signatureCurve struct {
	twistededwards.Curve
	base, key [][7]twistededwards.Point
}

func signatureTable(curve twistededwards.Curve, point twistededwards.Point) [][7]twistededwards.Point {
	table := make([][7]twistededwards.Point, (curve.API().Compiler().FieldBitLen()+2)/3)

	for i := range table {
		table[i][0] = point
		for j := 1; j < len(table[i]); j++ {
			table[i][j] = curve.Add(table[i][j-1], point)
		}
		point = curve.Double(curve.Double(curve.Double(point)))
	}
	return table
}

// selectTablePoint evaluates the 3-bit multilinear selector.
// The selector products are shared between X and Y.
func selectTablePoint(
	api frontend.API,
	table *[7]twistededwards.Point,
	b0, b1, b2 frontend.Variable,
) twistededwards.Point {
	b01 := api.Mul(b0, b1)
	weights := [8]frontend.Variable{
		1, b0, b1, b01,
		b2, api.Mul(b0, b2), api.Mul(b1, b2), api.Mul(b01, b2),
	}

	xs, ys := [8]frontend.Variable{0}, [8]frontend.Variable{1}
	for i, p := range table {
		xs[i+1], ys[i+1] = p.X, p.Y
	}

	// In-place multilinear interpolation.
	for bit := 0; bit < 3; bit++ {
		mask := 1 << bit
		for i := range xs {
			if i&mask != 0 {
				xs[i] = api.Sub(xs[i], xs[i^mask])
				ys[i] = api.Sub(ys[i], ys[i^mask])
			}
		}
	}

	result := twistededwards.Point{X: 0, Y: 0}
	for i, w := range weights {
		result.X = api.Add(result.X, api.Mul(xs[i], w))
		result.Y = api.Add(result.Y, api.Mul(ys[i], w))
	}
	return result
}

func (c *signatureCurve) DoubleBaseScalarMul(
	p, q twistededwards.Point,
	s, h frontend.Variable,
	_ ...algopts.AlgebraOption,
) twistededwards.Point {
	api := c.API()
	sBits := boundedBits(api, s, new(big.Int).Sub(c.Params().Order, big.NewInt(1)))
	hBits := boundedBits(api, h, new(big.Int).Sub(api.Compiler().Field(), big.NewInt(1)))

	for len(sBits) < len(hBits) {
		sBits = append(sBits, 0)
	}

	if c.base != nil {
		for len(hBits)%3 != 0 {
			sBits = append(sBits, 0)
			hBits = append(hBits, 0)
		}

		var result twistededwards.Point
		for i := range c.base {
			offset := 3 * i

			base := selectTablePoint(
				api, &c.base[i],
				sBits[offset], sBits[offset+1], sBits[offset+2],
			)
			if i == 0 {
				result = base
			} else {
				result = c.Add(result, base)
			}

			key := selectTablePoint(
				api, &c.key[i],
				hBits[offset], hBits[offset+1], hBits[offset+2],
			)
			result = c.Add(result, key)
		}
		return result
	}

	sum := c.Add(p, q)
	selectPoint := func(i int) twistededwards.Point {
		return twistededwards.Point{
			X: api.Lookup2(sBits[i], hBits[i], 0, p.X, q.X, sum.X),
			Y: api.Lookup2(sBits[i], hBits[i], 1, p.Y, q.Y, sum.Y),
		}
	}

	result := selectPoint(len(hBits) - 1)
	for i := len(hBits) - 2; i >= 0; i-- {
		result = c.Add(c.Double(result), selectPoint(i))
	}
	return result
}

func verifySignature(
	curve twistededwards.Curve,
	signature eddsa.Signature,
	message frontend.Variable,
	key eddsa.PublicKey,
) error {
	hash, err := snark.NewCircuitHash(curve.API())
	if err != nil {
		return err
	}
	if _, ok := curve.(*signatureCurve); !ok {
		return eddsa.Verify(curve, signature, message, key, hash)
	}

	hash.Write(signature.R.X, signature.R.Y, key.A.X, key.A.Y, message)

	base := twistededwards.Point{
		X: curve.Params().Base[0],
		Y: curve.Params().Base[1],
	}
	// Scalar decomposition already checks S < order.
	q := curve.DoubleBaseScalarMul(base, curve.Neg(key.A), signature.S, hash.Sum())
	curve.AssertIsOnCurve(q)
	q = curve.Add(curve.Neg(q), signature.R)

	cofactor := curve.Params().Cofactor
	if !cofactor.IsUint64() {
		return fmt.Errorf("invalid cofactor: %s", cofactor)
	}

	switch cofactor.Uint64() {
	case 4:
		q = curve.Double(curve.Double(q))
	case 8:
		q = curve.Double(curve.Double(curve.Double(q)))
	default:
		return fmt.Errorf("cofactor %d not implemented", cofactor.Uint64())
	}

	api := curve.API()
	valid := api.And(api.IsZero(q.X), api.IsZero(api.Sub(q.Y, 1)))
	api.AssertIsEqual(valid, 1)
	return nil
}
