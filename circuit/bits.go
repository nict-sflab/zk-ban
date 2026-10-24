package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/bits"
)

func boundedBits(api frontend.API, value frontend.Variable, bound *big.Int) []frontend.Variable {
	result := bits.ToBinary(api, value, bits.WithUnconstrainedOutputs(), bits.OmitModulusCheck())
	api.Compiler().(interface {
		MustBeLessOrEqCst([]frontend.Variable, *big.Int, frontend.Variable)
	}).MustBeLessOrEqCst(result, bound, value)
	// The bound check already constrains every output bit to be Boolean.
	for _, bit := range result {
		api.Compiler().MarkBoolean(bit)
	}
	return result
}
