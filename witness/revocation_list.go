package witness

import (
	"log"
	"maps"
	"math/big"
	"slices"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	"github.com/consensys/gnark-crypto/signature"
)

type RevocationList struct {
	Entries []RevocationEntry
}

type RevocationEntry struct {
	Version      uint64
	Period       *primitives.BigInt
	Accumulators []Accumulator
}

type RevocationListSize [2]int

func revocationBounds(nyms []*primitives.BigInt) []*primitives.BigInt {
	bounds := make([]*primitives.BigInt, len(nyms)+2)
	bounds[0] = primitives.NewBigInt(0)
	copy(bounds[1:], nyms)
	bounds[len(bounds)-1] = &primitives.BigInt{Int: *new(big.Int).Sub(snark.EcCurve.ScalarField(), big.NewInt(1))}
	return bounds
}

func (entry RevocationEntry) canReuse(nyms []*primitives.BigInt, publicKey signature.PublicKey) (bool, error) {
	const size = core.AccumulatorGroupSize
	if len(entry.Accumulators) != len(nyms)/(size-1)+1 {
		return false, nil
	}
	bounds := revocationBounds(nyms)
	for i, accumulator := range entry.Accumulators {
		start := i * (size - 1)
		expected := bounds[start:min(start+size, len(bounds))]
		if !slices.EqualFunc(accumulator.Nyms, expected, func(a, b *primitives.BigInt) bool {
			return a != nil && b != nil && a.Cmp(&b.Int) == 0
		}) {
			return false, nil
		}
	}
	message, err := entry.Accumulators[0].message(entry.Period, entry.Version)
	if err != nil {
		return false, err
	}
	valid, err := publicKey.Verify(entry.Accumulators[0].Signature, message, snark.NewCommitHash())
	return err == nil && valid, nil
}

var MimcInitBigInt = func() *primitives.BigInt {
	n, err := snark.CommitHash(big.NewInt(202506252))
	if err != nil {
		log.Fatal(err)
	}
	return &primitives.BigInt{*n}
}

func EmptyRevocationList() RevocationList {
	rl := RevocationList{Entries: make([]RevocationEntry, core.MaxPeriod)}
	for i := range rl.Entries {
		rl.Entries[i].Period = primitives.NewBigInt(20000101 + int64(i))
	}

	return rl
}

func (gsk *GroupSecretKey) GenerateRLFromNyms(previous RevocationList, nyms map[int64][]*primitives.BigInt, version uint64) (RevocationList, error) {
	oldEntries := make(map[int64]RevocationEntry, len(previous.Entries))
	for _, entry := range previous.Entries {
		oldEntries[entry.Period.Int64()] = entry
	}
	periods := slices.Sorted(maps.Keys(nyms))
	rl := RevocationList{Entries: make([]RevocationEntry, len(periods))}
	sortedNyms := make([][]*primitives.BigInt, len(periods))
	for i, period := range periods {
		entry, ok := oldEntries[period]
		if !ok {
			entry = RevocationEntry{Period: primitives.NewBigInt(period)}
		}
		rl.Entries[i] = entry
		sortedNyms[i] = slices.Clone(nyms[period])
		slices.SortFunc(sortedNyms[i], func(a, b *primitives.BigInt) int { return a.Cmp(&b.Int) })
		sortedNyms[i] = slices.CompactFunc(sortedNyms[i], func(a, b *primitives.BigInt) bool { return a.Cmp(&b.Int) == 0 })
	}
	return gsk.GenerateRL(rl, sortedNyms, version)
}
