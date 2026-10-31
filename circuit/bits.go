package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/bits"
)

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
