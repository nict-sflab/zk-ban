package circuit

import (
	"math/big"

	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/math/bits"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type Accumulator struct {
	Left      frontend.Variable `gnark:",secret"`
	Right     frontend.Variable `gnark:",secret"`
	Signature eddsa.Signature   `gnark:",secret"`
}

func (accumulator Accumulator) Circuit(target, period, ver frontend.Variable, pk eddsa.PublicKey, curve twistededwards.Curve) error {
	api := curve.API()
	bound := new(big.Int).Sub(api.Compiler().Field(), big.NewInt(1))
	// Left < target < Right < p also makes the first two decompositions canonical.
	leftBits := bits.ToBinary(api, accumulator.Left, bits.OmitModulusCheck())
	targetBits := bits.ToBinary(api, target, bits.OmitModulusCheck())
	rightBits := boundedBits(api, accumulator.Right, bound)
	api.AssertIsEqual(cmp.IsLessBinary(api, leftBits, targetBits), 1)
	api.AssertIsEqual(cmp.IsLessBinary(api, targetBits, rightBits), 1)
	h, err := snark.CircuitHash(api, witness.AccumulatorDomain, accumulator.Left, accumulator.Right, period, ver)
	if err != nil {
		return err
	}

	return verifySignature(curve, accumulator.Signature, h, pk)
}
