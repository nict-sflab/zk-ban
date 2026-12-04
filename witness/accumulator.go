package witness

import (
	"errors"
	"math/big"
	"runtime"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	"github.com/consensys/gnark-crypto/parallel"
)

const AccumulatorDomain int64 = 0x5a4b42414e03

type Accumulator struct {
	Nyms      []*primitives.BigInt
	Signature []byte
}

func (accumulator Accumulator) MerkleTree() ([]*big.Int, error) {
	const size = core.AccumulatorGroupSize
	if len(accumulator.Nyms) < 2 || len(accumulator.Nyms) > size {
		return nil, errors.New("invalid accumulator group size")
	}
	tree := make([]*big.Int, 2*size)
	modulus := snark.EcCurve.ScalarField()
	for _, nym := range accumulator.Nyms {
		if nym == nil || nym.Sign() < 0 || nym.Cmp(modulus) >= 0 {
			return nil, errors.New("invalid accumulator pseudonym")
		}
	}
	permutation := poseidon2.NewDefaultPermutation()
	var left, right [fr.Bytes]byte
	// Place each adjacent pair at sibling leaf positions; pad with the last nym.
	last := len(accumulator.Nyms) - 1
	for i := range size {
		l := accumulator.Nyms[min(i, last)]
		r := accumulator.Nyms[min(i+1, last)]
		h, err := permutation.Compress(l.FillBytes(left[:]), r.FillBytes(right[:]))
		if err != nil {
			return nil, err
		}
		tree[size+i] = new(big.Int).SetBytes(h)
	}
	for i := size - 1; i > 0; i-- {
		h, err := permutation.Compress(tree[2*i].FillBytes(left[:]), tree[2*i+1].FillBytes(right[:]))
		if err != nil {
			return nil, err
		}
		tree[i] = new(big.Int).SetBytes(h)
	}
	return tree, nil
}

func (accumulator Accumulator) message(period *primitives.BigInt, version uint64) ([]byte, error) {
	tree, err := accumulator.MerkleTree()
	if err != nil {
		return nil, err
	}
	h, err := snark.CommitHash(big.NewInt(AccumulatorDomain), &period.Int, new(big.Int).SetUint64(version), tree[1])
	if err != nil {
		return nil, err
	}
	return h.FillBytes(make([]byte, snark.NewCommitHash().BlockSize())), nil
}

func (gsk *GroupSecretKey) RandomAccumulator(period *primitives.BigInt, nyms []*primitives.BigInt, version uint64) ([]Accumulator, error) {
	bounds := revocationBounds(nyms)
	upper := bounds[len(bounds)-1]
	previous := bounds[0]
	for _, nym := range nyms {
		if nym == nil || nym.Sign() <= 0 || nym.Cmp(&upper.Int) >= 0 || previous.Cmp(&nym.Int) > 0 {
			return nil, errors.New("revoked pseudonyms must be sorted and within the accumulator bounds")
		}
		previous = nym
	}

	const size = core.AccumulatorGroupSize
	accumulators := make([]Accumulator, len(nyms)/(size-1)+1)

	for j := range accumulators {
		// Share the boundary leaf so every adjacent pair has a signed root.
		start := j * (size - 1)
		accumulator := Accumulator{
			Nyms: bounds[start:min(start+size, len(bounds))],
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
	if len(nyms) != len(rl.Entries) {
		return RevocationList{}, errors.New("revocation period count does not match pseudonym lists")
	}
	result := RevocationList{Entries: make([]RevocationEntry, len(rl.Entries))}
	publicKey := gsk.Public()
	entryErrors := make([]error, len(rl.Entries))
	parallel.Execute(len(rl.Entries), func(start, end int) {
		for i := start; i < end; i++ {
			entry := rl.Entries[i]
			reuse, err := entry.canReuse(nyms[i], publicKey)
			if err != nil {
				entryErrors[i] = err
				return
			}
			if reuse {
				result.Entries[i] = entry
				continue
			}
			if version <= entry.Version {
				entryErrors[i] = errors.New("changed revocation periods require a newer version")
				return
			}
			accumulators, err := gsk.RandomAccumulator(entry.Period, nyms[i], version)
			if err != nil {
				entryErrors[i] = err
				return
			}
			result.Entries[i] = RevocationEntry{
				Version:      version,
				Period:       entry.Period,
				Accumulators: accumulators,
			}
		}
	}, runtime.GOMAXPROCS(0))
	for _, err := range entryErrors {
		if err != nil {
			return RevocationList{}, err
		}
	}
	return result, nil
}
