package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/bits"
)

func assertBetween(api frontend.API, left, target, right frontend.Variable) {
	bound := new(big.Int).Sub(api.Compiler().Field(), big.NewInt(1))
	leftBits := bits.ToBinary(api, left, bits.OmitModulusCheck())
	lowerBits := bits.ToBinary(api, api.Sub(target, left, 1), bits.OmitModulusCheck())
	upperBits := bits.ToBinary(api, api.Sub(right, target, 1), bits.OmitModulusCheck())
	rightBits := boundedBits(api, right, bound)
	// Enforce Left + lower + upper + 2 = Right without field wraparound.
	var carry frontend.Variable = 2
	// Three spare bits keep each limb equation below the field modulus.
	limbBits := api.Compiler().FieldBitLen() - 3
	for offset := 0; offset < len(rightBits); offset += limbBits {
		end := min(offset+limbBits, len(rightBits))
		sum := api.Add(carry,
			bits.FromBinary(api, leftBits[offset:end], bits.WithUnconstrainedInputs()),
			bits.FromBinary(api, lowerBits[offset:end], bits.WithUnconstrainedInputs()),
			bits.FromBinary(api, upperBits[offset:end], bits.WithUnconstrainedInputs()))
		right := bits.FromBinary(api, rightBits[offset:end], bits.WithUnconstrainedInputs())
		if end == len(rightBits) {
			api.AssertIsEqual(sum, right)
		} else {
			carry = api.Div(api.Sub(sum, right), new(big.Int).Lsh(big.NewInt(1), uint(end-offset)))
			bits.ToBinary(api, carry, bits.WithNbDigits(2))
		}
	}
}

func boundedBits(api frontend.API, value frontend.Variable, bound *big.Int) []frontend.Variable {
	result := bits.ToBinary(api, value, bits.WithNbDigits(bound.BitLen()), bits.WithUnconstrainedOutputs(), bits.OmitModulusCheck())
	nbBits := len(result)
	// Pad with builder constants for gnark's field-width bound check.
	for len(result) < api.Compiler().FieldBitLen() {
		result = append(result, api.Add(0, 0))
	}
	api.Compiler().(interface {
		MustBeLessOrEqCst([]frontend.Variable, *big.Int, frontend.Variable)
	}).MustBeLessOrEqCst(result, bound, value)
	// The bound check already constrains every output bit to be Boolean.
	for _, bit := range result {
		api.Compiler().MarkBoolean(bit)
	}
	return result[:nbBits]
}
