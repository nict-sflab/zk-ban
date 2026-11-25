package zkban

import (
	"errors"
	"runtime"
	"sync"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type SyncProof struct {
	Proof   *groth16bls.Proof
	Period  *primitives.BigInt
	Version uint64
}

type PreparedSync struct {
	keys  []*groth16bls.VerifyingKey
	known [][]fr.Element
}

func SyncProve(usk *zkbanw.UserSecretKey, entry zkbanw.RevocationEntry, prover *snark.SyncParams) (*SyncProof, error) {
	wit, err := circuit.NewSyncWitness(usk, entry)
	if err != nil {
		return nil, err
	}
	proof, err := groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
	if err != nil {
		return nil, err
	}
	result := &SyncProof{
		Proof:   proof.(*groth16bls.Proof),
		Period:  new(primitives.BigInt),
		Version: entry.Version,
	}
	result.Period.Set(&entry.Period.Int)
	return result, nil
}

func SyncProves(usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.SyncParams) ([]*SyncProof, error) {
	proofs := make([]*SyncProof, len(rl.Entries))
	parallelism := min(8, max(1, runtime.GOMAXPROCS(0)/2))
	proofErrors := make([]error, len(rl.Entries))
	var wg sync.WaitGroup
	for worker := 0; worker < min(parallelism, len(rl.Entries)); worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := worker; i < len(rl.Entries); i += parallelism {
				proof, err := SyncProve(usk, rl.Entries[i], prover)
				if err != nil {
					proofErrors[i] = err
					return
				}
				proofs[i] = proof
			}
		}(worker)
	}
	wg.Wait()
	for _, err := range proofErrors {
		if err != nil {
			return nil, err
		}
	}
	return proofs, nil
}

func SyncPrepare(rl zkbanw.RevocationList, key *snark.SyncVerifyingKey) (*PreparedSync, error) {
	if len(rl.Entries) == 0 {
		return nil, errors.New("invalid sync period count")
	}
	prepared := &PreparedSync{
		keys:  make([]*groth16bls.VerifyingKey, len(rl.Entries)),
		known: make([][]fr.Element, len(rl.Entries)),
	}
	for i, entry := range rl.Entries {
		wit, err := circuit.NewPublicSyncWitness(entry)
		if err != nil {
			return nil, err
		}
		prepared.keys[i] = key.Groth16
		prepared.known[i] = wit.Vector().(fr.Vector)[1:]
	}
	return prepared, nil
}
