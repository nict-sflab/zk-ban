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
func ProveNonRevocation(binding *primitives.BigInt, period, counter int64, bindingType int, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, prover *snark.SnarkProver) (groth16.Proof, error) {
	wit, err := circuit.NewNonRevocationWitness(binding, period, counter, bindingType, usk, rl)
	if err != nil {
		return nil, err
	}
	return groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
}

// VerifyNonRevocation binds the proof to the identifier from the primary proof
// and the verifier's trusted period, binding type, and current revocation list.
func VerifyNonRevocation(proof groth16.Proof, binding *primitives.BigInt, period int64, bindingType int, rl zkbanw.RevocationList, verifyKey groth16.VerifyingKey) error {
	if proof == nil {
		return errors.New("missing non-revocation proof")
	}
	wit, err := circuit.NewPublicNonRevocationWitness(binding, period, bindingType, rl)
	if err != nil {
		return err
	}
	return groth16.Verify(proof, verifyKey, wit)
}
