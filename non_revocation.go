package zkban

import (
	"errors"
	"linkg16"
	"sync"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

type PreparedNonRevocation struct {
	keys  []*groth16bls.VerifyingKey
	known [][]fr.Element
}

func ProveNonRevocation(usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.NonRevocationParams) ([]*groth16bls.Proof, error) {
	if len(rl.Entries) > prover.VerifyKey.MaxPeriods {
		return nil, errors.New("invalid non-revocation period count")
	}
	proofs := make([]*groth16bls.Proof, len(rl.Entries))
	const parallelism = 32
	proofErrors := make([]error, len(rl.Entries))
	var wg sync.WaitGroup
	for worker := 0; worker < min(parallelism, len(rl.Entries)); worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := worker; i < len(rl.Entries); i += parallelism {
				wit, err := circuit.NewNonRevocationWitness(usk, rl.Entries[i])
				if err != nil {
					proofErrors[i] = err
					return
				}
				proof, err := groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
				if err != nil {
					proofErrors[i] = err
					return
				}
				proofs[i] = proof.(*groth16bls.Proof)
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

func PrepareNonRevocation(rl zkbanw.RevocationList, key *snark.NonRevocationVerifyingKey) (*PreparedNonRevocation, error) {
	if len(rl.Entries) == 0 || len(rl.Entries) > key.MaxPeriods {
		return nil, errors.New("invalid non-revocation period count")
	}
	prepared := &PreparedNonRevocation{
		keys:  make([]*groth16bls.VerifyingKey, len(rl.Entries)),
		known: make([][]fr.Element, len(rl.Entries)),
	}
	for i, entry := range rl.Entries {
		wit, err := circuit.NewPublicNonRevocationWitness(entry)
		if err != nil {
			return nil, err
		}
		prepared.keys[i] = key.Groth16
		prepared.known[i] = wit.Vector().(fr.Vector)[1:]
	}
	return prepared, nil
}

func proveLinked(proof groth16.Proof, public witness.Witness, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, key groth16.VerifyingKey, periods []*groth16bls.Proof, nonRevocationKey *snark.NonRevocationVerifyingKey) (*linkg16.Proof, error) {
	if len(periods) != len(rl.Entries) {
		return nil, errors.New("non-revocation proof count does not match revocation list")
	}
	prepared, err := PrepareNonRevocation(rl, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	proofs := make([]*groth16bls.Proof, 1+len(periods))
	proofs[0] = proof.(*groth16bls.Proof)
	copy(proofs[1:], periods)
	keys := make([]*groth16bls.VerifyingKey, len(proofs))
	keys[0] = key.(*groth16bls.VerifyingKey)
	copy(keys[1:], prepared.keys)
	known := make([][]fr.Element, len(proofs))
	known[0] = public.Vector().(fr.Vector)[1:]
	copy(known[1:], prepared.known)
	var hidden fr.Element
	hidden.SetBigInt(&usk.Number.Int)
	return linkg16.Link([]fr.Element{hidden}, proofs, keys, known)
}

func (prepared *PreparedNonRevocation) Verify(proof *linkg16.Proof) error {
	keys, known := prepared.keys, prepared.known
	if len(keys) == 1 {
		keys = []*groth16bls.VerifyingKey{keys[0], keys[0]}
		known = [][]fr.Element{known[0], known[0]}
	}
	return linkg16.Verify(proof, keys, known)
}

func (prepared *PreparedNonRevocation) VerifyLinked(proof *linkg16.Proof, public fr.Vector, key groth16.VerifyingKey) error {
	keys := make([]*groth16bls.VerifyingKey, 1+len(prepared.keys))
	keys[0] = key.(*groth16bls.VerifyingKey)
	copy(keys[1:], prepared.keys)
	known := make([][]fr.Element, len(keys))
	known[0] = public
	copy(known[1:], prepared.known)
	return linkg16.Verify(proof, keys, known)
}
