package zkban

import (
	"errors"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

func ProveNonRevocation(hash *primitives.BigInt, tag int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, prover *snark.SnarkProver) (groth16.Proof, error) {
	wit, err := circuit.NewNonRevocationWitness(hash, tag, signer, rl, gpk)
	if err != nil {
		return nil, err
	}
	return groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
}

func VerifyNonRevocation(proof groth16.Proof, hash *primitives.BigInt, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, verifyKey groth16.VerifyingKey) error {
	if proof == nil {
		return errors.New("missing non-revocation proof")
	}
	wit, err := circuit.NewPublicNonRevocationWitness(hash, rl, gpk)
	if err != nil {
		return err
	}
	return groth16.Verify(proof, verifyKey, wit)
}
