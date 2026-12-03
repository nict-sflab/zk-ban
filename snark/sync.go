package snark

import (
	"errors"

	bls381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type SyncVerifyingKey struct {
	Groth16 *groth16bls.VerifyingKey
}

type SyncParams struct {
	*SnarkParams
	VerifyKey *SyncVerifyingKey
}

func NewSyncParams(params *SnarkParams) (*SyncParams, error) {
	vk, ok := params.VerifyKey.(*groth16bls.VerifyingKey)
	if !ok {
		return nil, errors.New("sync linking requires BLS12-381")
	}
	_, _, _, generator := bls381.Generators()
	if !vk.G2.Gamma.Equal(&generator) {
		return nil, errors.New("sync linking requires a LinkG16 setup")
	}
	return &SyncParams{
		SnarkParams: params,
		VerifyKey:   &SyncVerifyingKey{Groth16: vk},
	}, nil
}
