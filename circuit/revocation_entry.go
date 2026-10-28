package circuit

import (
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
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
	for counter, accumulator := range rl.Accumulators {
		nym, err := snark.CircuitHash(api, rl.Period, counter, usk)
		if err != nil {
			return err
		}

		err = accumulator.Circuit(nym, rl.Period, rl.Version, gpk, curve)
		if err != nil {
			return err
		}
	}
	return nil
}
