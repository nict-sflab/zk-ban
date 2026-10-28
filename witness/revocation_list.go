package witness

import (
	"log"
	"math/big"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
)

type RevocationList struct {
	Version uint64
	Period  uint64
	Entries []RevocationEntry
}
type RevocationEntry struct {
	Version      uint64
	Period       *primitives.BigInt
	Accumulators []Accumulator
}

type RevocationListSize [2]int

var MimcInitBigInt = func() *primitives.BigInt {
	n, err := snark.CommitHash(big.NewInt(202506252))
	if err != nil {
		log.Fatal(err)
	}
	return &primitives.BigInt{*n}
}

func EmptyRevocationList() RevocationList {
	rl := RevocationList{}

	for range core.MaxPeriod {
		accumulators := make([]Accumulator, core.MaxSession)
		period := primitives.NewBigInt(20000101)
		entry := RevocationEntry{
			Period:       period,
			Accumulators: accumulators,
		}
		rl.Entries = append(rl.Entries, entry)
	}

	return rl
}
