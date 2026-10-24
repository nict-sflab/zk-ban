package circuit

import (
	"math/big"

	"github.com/akakou/zk-ban/snark"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type signatureCurve struct {
	twistededwards.Curve
	base, key [][3]twistededwards.Point
}

func signatureTable(curve twistededwards.Curve, point twistededwards.Point) [][3]twistededwards.Point {
	table := make([][3]twistededwards.Point, (curve.API().Compiler().FieldBitLen()+1)/2)
	for i := range table {
		double := curve.Double(point)
		table[i] = [3]twistededwards.Point{point, double, curve.Add(point, double)}
		point = curve.Double(double)
	}
	return table
}

func (c *signatureCurve) DoubleBaseScalarMul(p, q twistededwards.Point, s, h frontend.Variable) twistededwards.Point {
	api := c.API()
	sBits := boundedBits(api, s, new(big.Int).Sub(c.Params().Order, big.NewInt(1)))
	hBits := boundedBits(api, h, new(big.Int).Sub(api.Compiler().Field(), big.NewInt(1)))
	for len(sBits) < len(hBits) {
		sBits = append(sBits, 0)
	}
	if c.base != nil {
		if len(hBits)%2 != 0 {
			sBits, hBits = append(sBits, 0), append(hBits, 0)
		}
		var result twistededwards.Point
		for i := range c.base {
			for j, digits := range [][]frontend.Variable{sBits, hBits} {
				table := c.base[i]
				if j == 1 {
					table = c.key[i]
				}
				point := twistededwards.Point{
					X: api.Lookup2(digits[2*i], digits[2*i+1], 0, table[0].X, table[1].X, table[2].X),
					Y: api.Lookup2(digits[2*i], digits[2*i+1], 1, table[0].Y, table[1].Y, table[2].Y),
				}
				if i == 0 && j == 0 {
					result = point
				} else {
					result = c.Add(result, point)
				}
			}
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

func verifySignature(curve twistededwards.Curve, signature eddsa.Signature, message frontend.Variable, key eddsa.PublicKey) error {
	hash, err := snark.NewCircuitHash(curve.API())
	if err != nil {
		return err
	}
	return eddsa.Verify(curve, signature, message, key, hash)
}
