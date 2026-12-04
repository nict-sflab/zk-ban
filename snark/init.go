package snark

import (
	"errors"
	"linkg16"

	constraintbls "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func InitSNARK[T frontend.Circuit](w T) (*SnarkParams, error) {
	ccs, err := frontend.Compile(EcCurve.ScalarField(), r1cs.NewBuilder, w)

	if err != nil {
		return nil, err
	}

	bls, ok := ccs.(*constraintbls.R1CS)
	if !ok {
		return nil, errors.New("LinkG16 requires BLS12-381")
	}
	pk, vk, err := linkg16.Setup(bls)

	if err != nil {
		return nil, err
	}

	return &SnarkParams{ccs, pk, vk, w}, nil
}
