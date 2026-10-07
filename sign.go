package zkban

import (
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

type Signature struct {
	Commit             *zkbanw.SignCommit
	Proof              groth16.Proof
	NonRevocationProof groth16.Proof
}

func Sign(m *primitives.BigInt, counter int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, prover, nonRevocationProver *snark.SnarkProver) (*Signature, error) {
	sessionTag := signer.SessionTag(counter)
	r := primitives.RandBigInt()

	comm, err := signer.CommitSign(m, r, sessionTag)
	if err != nil {
		return nil, err
	}

	wit, err := circuit.NewSignWitness(m, r, counter, comm, signer, gpk)
	if err != nil {
		return nil, err
	}

	proof, err := groth16.Prove(prover.ConstraintSystem, prover.ProveKey, wit)
	if err != nil {
		return nil, err
	}

	nonRevocationProof, err := ProveNonRevocation(comm.Nym, signer.Period, counter, circuit.NymBinding, signer.UserSecretKey, rl, nonRevocationProver)
	if err != nil {
		return nil, err
	}
	signature := Signature{
		Commit:             comm,
		Proof:              proof,
		NonRevocationProof: nonRevocationProof,
	}
	return &signature, nil
}

func (signature *Signature) Verify(m *primitives.BigInt, period int64, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, verifyKey, nonRevocationVerifyKey groth16.VerifyingKey) error {
	pubWit, err := circuit.NewPublicSignWitness(m, 0, signature.Commit, period, gpk)
	if err != nil {
		return err
	}

	if err = groth16.Verify(signature.Proof, verifyKey, pubWit); err != nil {
		return err
	}
	return VerifyNonRevocation(signature.NonRevocationProof, signature.Commit.Nym, period, circuit.NymBinding, rl, nonRevocationVerifyKey)
}
