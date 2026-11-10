package circuit

import (
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	nativeposeidon2 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	stdposeidon2 "github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type RevocationEntry struct {
	Version      frontend.Variable `gnark:",public"`
	Period       frontend.Variable `gnark:",public"`
	Accumulators []Accumulator
}

func NewRevocationEntryAssigned(entry witness.RevocationEntry) RevocationEntry {
	result := RevocationEntry{Version: entry.Version, Period: entry.Period.Int}
	result.Accumulators = make([]Accumulator, core.MaxSession)

	return result
}

func (rl RevocationEntry) CheckRevocation(usk frontend.Variable, gpk eddsa.PublicKey, curve twistededwards.Curve) error {
	api := curve.API()
	p := nativeposeidon2.GetDefaultParameters()
	permutation, err := stdposeidon2.NewPoseidon2FromParameters(api, p.Width, p.NbFullRounds, p.NbPartialRounds)
	if err != nil {
		return err
	}
	prefix := permutation.Compress(0, rl.Period)
	context, err := snark.CircuitHash(api, witness.AccumulatorDomain, rl.Period, rl.Version)
	if err != nil {
		return err
	}
	for counter, accumulator := range rl.Accumulators {
		nym := permutation.Compress(permutation.Compress(prefix, counter), usk)
		err = accumulator.Circuit(nym, context, gpk, curve, permutation)
		if err != nil {
			return err
		}
	}
	return nil
}
