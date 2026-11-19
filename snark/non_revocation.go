package snark

import (
	"errors"

	bls381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type NonRevocationVerifyingKey struct {
	Groth16 *groth16bls.VerifyingKey
}

type NonRevocationParams struct {
	*SnarkParams
	VerifyKey *NonRevocationVerifyingKey
}

func NewNonRevocationParams(params *SnarkParams) (*NonRevocationParams, error) {
	vk, ok := params.VerifyKey.(*groth16bls.VerifyingKey)
	if !ok {
		return nil, errors.New("non-revocation linking requires BLS12-381")
	}
	_, _, _, generator := bls381.Generators()
	if !vk.G2.Gamma.Equal(&generator) {
		return nil, errors.New("non-revocation linking requires a LinkG16 setup")
	}
	return &NonRevocationParams{
		SnarkParams: params,
		VerifyKey:   &NonRevocationVerifyingKey{Groth16: vk},
	}, nil
}
