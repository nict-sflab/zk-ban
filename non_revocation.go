package zkban

import (
	"errors"
	"slices"
	"strconv"
	"sync"

	"github.com/akakou/hiciap/aggregate"
	"github.com/akakou/hiciap/hiciap"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

// Keep individual period proofs on the prover; send only the aggregate proof.
type NonRevocationCache struct {
	key    groth16.ProvingKey
	inputs []fr.Vector
	proofs []*groth16bls.Proof
}

type PreparedNonRevocation struct {
	key   *snark.NonRevocationVerifyingKey
	cache *aggregate.Cache
	ids   []string
}

func ProveNonRevocationPeriods(usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.NonRevocationParams, cache *NonRevocationCache) ([]*groth16bls.Proof, error) {
	if len(rl.Entries) == 0 || len(rl.Entries) > prover.VerifyKey.Aggregation.Size-2 {
		return nil, errors.New("invalid non-revocation period count")
	}
	if cache == nil {
		cache = &NonRevocationCache{}
	}
	proofs := make([]*groth16bls.Proof, len(rl.Entries))
	inputs := make([]fr.Vector, len(rl.Entries))
	for i, entry := range rl.Entries {
		public, err := circuit.NewPublicNonRevocationWitness(entry)
		if err != nil {
			return nil, err
		}
		inputs[i] = public.Vector().(fr.Vector)
		inputs[i][0].SetBigInt(&usk.Number.Int)
		if cache.key == prover.ProveKey && i < len(cache.proofs) && slices.Equal(cache.inputs[i], inputs[i]) {
			proofs[i] = cache.proofs[i]
		}
	}
	const parallelism = 4
	proofErrors := make([]error, len(rl.Entries))
	var wg sync.WaitGroup
	for worker := 0; worker < min(parallelism, len(rl.Entries)); worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := worker; i < len(rl.Entries); i += parallelism {
				if proofs[i] != nil {
					continue
				}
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
	cache.key, cache.inputs, cache.proofs = prover.ProveKey, inputs, slices.Clone(proofs)
	return proofs, nil
}

func PrepareNonRevocation(rl zkbanw.RevocationList, key *snark.NonRevocationVerifyingKey) (*PreparedNonRevocation, error) {
	if len(rl.Entries) == 0 || len(rl.Entries) > key.Aggregation.Size-2 {
		return nil, errors.New("invalid non-revocation period count")
	}
	cache, err := aggregate.NewCache(key.Groth16)
	if err != nil {
		return nil, err
	}
	prepared := &PreparedNonRevocation{key: key, cache: cache, ids: make([]string, key.Aggregation.Size-2)}
	for i, entry := range rl.Entries {
		wit, err := circuit.NewPublicNonRevocationWitness(entry)
		if err != nil {
			return nil, err
		}
		prepared.ids[i] = strconv.Itoa(i)
		if err := cache.Prepare(prepared.ids[i], wit.Vector().(fr.Vector)[1:]); err != nil {
			return nil, err
		}
	}
	for i := len(rl.Entries); i < len(prepared.ids); i++ {
		prepared.ids[i] = "0"
	}
	return prepared, nil
}

func (prepared *PreparedNonRevocation) prepareProtocol(public fr.Vector, key groth16.VerifyingKey) (*aggregate.Cache, []string, error) {
	cache, err := aggregate.NewCache(key.(*groth16bls.VerifyingKey))
	if err != nil {
		return nil, nil, err
	}
	if err := cache.Prepare("protocol", public); err != nil {
		return nil, nil, err
	}
	ids := make([]string, len(prepared.ids))
	for i := range ids {
		ids[i] = "protocol"
	}
	return cache, ids, nil
}

func proveLinked(proof groth16.Proof, public witness.Witness, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, key groth16.VerifyingKey, prover *snark.NonRevocationParams, cache *NonRevocationCache) (*hiciap.LinkedProof, error) {
	periods, err := ProveNonRevocationPeriods(usk, rl, prover, cache)
	if err != nil {
		return nil, err
	}
	prepared, err := PrepareNonRevocation(rl, prover.VerifyKey)
	if err != nil {
		return nil, err
	}
	protocol, ids, err := prepared.prepareProtocol(public.Vector().(fr.Vector)[1:], key)
	if err != nil {
		return nil, err
	}
	protocolDigest, err := protocol.StatementDigest(ids)
	if err != nil {
		return nil, err
	}
	periodDigest, err := prepared.cache.StatementDigest(prepared.ids)
	if err != nil {
		return nil, err
	}
	protocols := make([]*groth16bls.Proof, len(ids))
	padded := make([]*groth16bls.Proof, len(prepared.ids))
	copy(padded, periods)
	for i := range protocols {
		protocols[i] = proof.(*groth16bls.Proof)
		if i >= len(periods) {
			padded[i] = periods[0]
		}
	}
	var hidden fr.Element
	hidden.SetBigInt(&usk.Number.Int)
	return aggregate.ProveLinkedFS(
		[]*groth16bls.VerifyingKey{key.(*groth16bls.VerifyingKey), prover.VerifyKey.Groth16},
		prover.AggregationKey, [][]*groth16bls.Proof{protocols, padded}, hidden,
		[][32]byte{protocolDigest, periodDigest},
	)
}

func ProveNonRevocation(usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.NonRevocationParams, cache *NonRevocationCache) (*hiciap.Proof, error) {
	periods, err := ProveNonRevocationPeriods(usk, rl, prover, cache)
	if err != nil {
		return nil, err
	}
	prepared, err := PrepareNonRevocation(rl, prover.VerifyKey)
	if err != nil {
		return nil, err
	}
	digest, err := prepared.cache.StatementDigest(prepared.ids)
	if err != nil {
		return nil, err
	}
	proofs := make([]*groth16bls.Proof, len(prepared.ids))
	copy(proofs, periods)
	for i := len(periods); i < len(proofs); i++ {
		proofs[i] = periods[0]
	}
	var hidden fr.Element
	hidden.SetBigInt(&usk.Number.Int)
	return aggregate.ProveAggregateFS(prover.VerifyKey.Groth16, prover.AggregationKey, proofs, hidden, digest)
}

func (prepared *PreparedNonRevocation) Verify(proof *hiciap.Proof) error {
	valid, err := prepared.cache.VerifyAggregateFS(prepared.ids, prepared.key.Aggregation, proof)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("non-revocation aggregate pairing doesn't match")
	}
	return nil
}

func (prepared *PreparedNonRevocation) VerifyLinked(proof *hiciap.LinkedProof, public fr.Vector, key groth16.VerifyingKey) error {
	protocol, ids, err := prepared.prepareProtocol(public, key)
	if err != nil {
		return err
	}
	valid, err := aggregate.VerifyLinkedFS(
		[]*aggregate.Cache{protocol, prepared.cache}, [][]string{ids, prepared.ids}, prepared.key.Aggregation, proof,
	)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("linked aggregate pairing doesn't match")
	}
	return nil
}
