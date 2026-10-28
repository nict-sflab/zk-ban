package snark

import (
	"errors"

	"github.com/akakou/hiciap/tipp"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type NonRevocationVerifyingKey struct {
	Groth16     *groth16bls.VerifyingKey
	Aggregation *tipp.VerifyingKey
}

type NonRevocationParams struct {
	*SnarkParams
	VerifyKey      *NonRevocationVerifyingKey
	AggregationKey *tipp.ProvingKey
}

func NewNonRevocationParams(params *SnarkParams, maxPeriods int) (*NonRevocationParams, error) {
	vk, ok := params.VerifyKey.(*groth16bls.VerifyingKey)
	if !ok || maxPeriods < 1 {
		return nil, errors.New("non-revocation aggregation requires BLS12-381 and a positive period limit")
	}
	size := 16
	// Reserve two HICIAP slots.
	for size-2 < maxPeriods {
		size *= 2
	}
	pk, avk, err := tipp.Setup(size)
	if err != nil {
		return nil, err
	}
	return &NonRevocationParams{
		SnarkParams: params, AggregationKey: pk,
		VerifyKey: &NonRevocationVerifyingKey{Groth16: vk, Aggregation: avk},
	}, nil
}
