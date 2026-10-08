package zkban

import (
	"errors"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

// ProveNonRevocation creates the separate proof attached to a signature or update.
// It can also refresh that proof after a revocation list change.
func ProveNonRevocation(hash *primitives.BigInt, period, tag int64, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.SnarkProver) (groth16.Proof, error) {
	wit, err := circuit.NewNonRevocationWitness(hash, period, tag, usk, rl)
	if err != nil {
		return nil, err
	}
	return groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
}

// VerifyNonRevocation binds the proof to the hash authenticated by the primary
// proof and the verifier's current revocation list.
func VerifyNonRevocation(proof groth16.Proof, hash *primitives.BigInt, rl zkbanw.RevocationList, verifyKey groth16.VerifyingKey) error {
	if proof == nil {
		return errors.New("missing non-revocation proof")
	}
	wit, err := circuit.NewPublicNonRevocationWitness(hash, rl)
	if err != nil {
		return err
	}
	return groth16.Verify(proof, verifyKey, wit)
}
