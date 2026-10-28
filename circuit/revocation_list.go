package circuit

import (
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type RevokedNymsPerPeriod struct {
	Period       frontend.Variable `gnark:",public"`
	Accumulators []Accumulator
}

type RevocationList struct {
	Version frontend.Variable `gnark:",public"`
	Entries []RevokedNymsPerPeriod
}

func NewRevocationListAssigned(rl witness.RevocationList) RevocationList {
	result := RevocationList{Version: rl.Version, Entries: make([]RevokedNymsPerPeriod, len(rl.Entries))}
	for i := range core.MaxPeriod {
		entry := rl.Entries[i]
		result.Entries[i] = RevokedNymsPerPeriod{
			Period:       entry.Period.Int,
			Accumulators: make([]Accumulator, core.MaxSession),
		}
	}
	return result
}

func (rl RevocationList) CheckRevocation(usk frontend.Variable, gpk eddsa.PublicKey, curve twistededwards.Curve) error {
	api := curve.API()
	for _, entry := range rl.Entries {
		for counter, accumulator := range entry.Accumulators {
			nym, err := snark.CircuitHash(api, entry.Period, counter, usk)
			if err != nil {
				return err
			}

			err = accumulator.Circuit(nym, entry.Period, rl.Version, gpk, curve)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
