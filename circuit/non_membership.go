package circuit

import (
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type Accumulator struct {
	Left      frontend.Variable `gnark:",secret"`
	Right     frontend.Variable `gnark:",secret"`
	Signature eddsa.Signature   `gnark:",secret"`
}

func (accumulator Accumulator) Circuit(target, period, ver frontend.Variable, pk eddsa.PublicKey, api frontend.API) error {
	leftBits := api.ToBinary(accumulator.Left)
	targetBits := api.ToBinary(target)
	rightBits := api.ToBinary(accumulator.Right)
	api.AssertIsEqual(cmp.IsLessBinary(api, leftBits, targetBits), 1)
	api.AssertIsEqual(cmp.IsLessBinary(api, targetBits, rightBits), 1)
	h, err := snark.CircuitHash(api, witness.AccumulatorDomain, accumulator.Left, accumulator.Right, period, ver)
	if err != nil {
		return err
	}

	curve, err := twistededwards.NewEdCurve(api, snark.TwistededwardsCurve)
	if err != nil {
		return err
	}

	hash, err := snark.NewCircuitHash(api)
	if err != nil {
		return err
	}

	err = eddsa.Verify(curve, accumulator.Signature, h, pk, hash)
	if err != nil {
		return err
	}

	return nil
}
