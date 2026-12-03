package circuit

import (
	"github.com/akakou/zk-ban/core"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/math/bits"
	"github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type Accumulator struct {
	Left      frontend.Variable                        `gnark:",secret"`
	Right     frontend.Variable                        `gnark:",secret"`
	Index     frontend.Variable                        `gnark:",secret"`
	Proof     [core.AccumulatorDepth]frontend.Variable `gnark:",secret"`
	Signature eddsa.Signature                          `gnark:",secret"`
}

func (accumulator Accumulator) Circuit(target, context frontend.Variable, pk eddsa.PublicKey, curve twistededwards.Curve, permutation *poseidon2.Permutation) error {
	api := curve.API()
	assertBetween(api, accumulator.Left, target, accumulator.Right)
	pathBits := bits.ToBinary(api, accumulator.Index, bits.WithNbDigits(core.AccumulatorDepth))
	root := permutation.Compress(accumulator.Left, accumulator.Right)
	for level, sibling := range accumulator.Proof {
		left := api.Select(pathBits[level], sibling, root)
		right := api.Select(pathBits[level], root, sibling)
		root = permutation.Compress(left, right)
	}
	message := permutation.Compress(context, root)

	return verifySignature(curve, accumulator.Signature, message, pk)
}
