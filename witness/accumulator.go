package witness

import (
	"errors"
	"math/big"

	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
)

const AccumulatorDomain int64 = 0x5a4b42414e

type Accumulator struct {
	Left      *primitives.BigInt
	Right     *primitives.BigInt
	Signature []byte
}

func (accumulator Accumulator) message(period *primitives.BigInt, version uint64) ([]byte, error) {
	h, err := snark.CommitHash(big.NewInt(AccumulatorDomain), &accumulator.Left.Int, &accumulator.Right.Int, &period.Int, new(big.Int).SetUint64(version))
	if err != nil {
		return nil, err
	}
	return h.FillBytes(make([]byte, snark.NewCommitHash().BlockSize())), nil
}

func (gsk *GroupSecretKey) RandomAccumulator(period *primitives.BigInt, nyms []*primitives.BigInt, version uint64) ([]Accumulator, error) {
	lower := primitives.NewBigInt(0)
	modulus := snark.EcCurve.ScalarField()
	one := big.NewInt(1)
	upperInt := new(big.Int)
	upperInt.Sub(modulus, one)
	upper := &primitives.BigInt{
		Int: *upperInt,
	}

	bounds := []*primitives.BigInt{lower}
	bounds = append(bounds, nyms...)
	bounds = append(bounds, upper)
	boundCount := len(bounds)
	accumulatorCount := boundCount - 1
	accumulators := make([]Accumulator, accumulatorCount)

	for j := range accumulators {
		accumulator := Accumulator{
			Left:  bounds[j],
			Right: bounds[j+1],
		}
		message, err := accumulator.message(period, version)
		if err != nil {
			return nil, err
		}

		hasher := snark.NewCommitHash()
		signature, err := gsk.Sign(message, hasher)
		if err != nil {
			return nil, err
		}
		accumulator.Signature = signature
		accumulators[j] = accumulator
	}
	return accumulators, nil
}

func (gsk *GroupSecretKey) GenerateRL(rl RevocationList, nyms [][]*primitives.BigInt, version uint64) (RevocationList, error) {
	entryCount := len(rl.Entries)
	if len(nyms) != entryCount {
		return RevocationList{}, errors.New("revocation period count does not match pseudonym lists")
	}
	entries := make([]RevocationEntry, entryCount)
	result := RevocationList{
		Version: version,
		Period:  rl.Period,
		Entries: entries,
	}
	for i, entry := range rl.Entries {
		unchanged := len(entry.Accumulators) == len(nyms[i])+1
		for j := 0; unchanged && j < len(nyms[i]); j++ {
			unchanged = entry.Accumulators[j].Right != nil && entry.Accumulators[j].Right.Cmp(&nyms[i][j].Int) == 0
		}
		if unchanged && entry.Accumulators[0].Left != nil && entry.Accumulators[0].Right != nil {
			message, err := entry.Accumulators[0].message(entry.Period, entry.Version)
			if err != nil {
				return RevocationList{}, err
			}
			valid, err := gsk.Public().Verify(entry.Accumulators[0].Signature, message, snark.NewCommitHash())
			if err == nil && valid {
				result.Entries[i] = entry
				continue
			}
		}
		if version <= entry.Version {
			return RevocationList{}, errors.New("changed revocation periods require a newer version")
		}
		accumulators, err := gsk.RandomAccumulator(entry.Period, nyms[i], version)
		if err != nil {
			return RevocationList{}, err
		}
		result.Entries[i] = RevocationEntry{
			Version:      version,
			Period:       entry.Period,
			Accumulators: accumulators,
		}
	}
	return result, nil
}
