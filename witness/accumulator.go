package witness

import (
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

	domain := big.NewInt(AccumulatorDomain)
	versionInt := new(big.Int)
	versionInt.SetUint64(version)

	for j := range accumulators {
		accumulator := Accumulator{
			Left:  bounds[j],
			Right: bounds[j+1],
		}
		h, err := snark.CommitHash(
			domain,
			&accumulator.Left.Int,
			&accumulator.Right.Int,
			&period.Int,
			versionInt,
		)
		if err != nil {
			return nil, err
		}

		hasher := snark.NewCommitHash()
		blockSize := hasher.BlockSize()
		block := make([]byte, blockSize)
		message := h.FillBytes(block)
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
	entries := make([]RevokedNymsPerPeriod, entryCount)
	result := RevocationList{
		Version: version,
		Entries: entries,
	}
	for i, entry := range rl.Entries {
		accumulators, err := gsk.RandomAccumulator(entry.Period, nyms[i], version)
		if err != nil {
			return RevocationList{}, err
		}
		result.Entries[i] = RevokedNymsPerPeriod{
			Period:       entry.Period,
			Accumulators: accumulators,
		}
	}
	return result, nil
}
