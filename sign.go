package zkban

import (
	"linkg16"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type Signature struct {
	Commit *zkbanw.SignCommit
	Proof  *linkg16.Proof
}

func Sign(m *primitives.BigInt, counter int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, prover *snark.SnarkProver, nonRevocationProofs []*groth16bls.Proof, nonRevocationKey *snark.NonRevocationVerifyingKey) (*Signature, error) {
	r := primitives.RandBigInt()

	comm, err := signer.CommitSign(m, r, counter)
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

	public, err := wit.Public()
	if err != nil {
		return nil, err
	}
	linked, err := proveLinked(proof, public, signer.UserSecretKey, rl, prover.VerifyKey, nonRevocationProofs, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	signature := Signature{
		Commit: comm,
		Proof:  linked,
	}
	return &signature, nil
}

func (signature *Signature) Verify(m *primitives.BigInt, period int64, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, verifyKey groth16.VerifyingKey, nonRevocationVerifyKey *snark.NonRevocationVerifyingKey) error {
	pubWit, err := circuit.NewPublicSignWitness(m, signature.Commit, period, gpk)
	if err != nil {
		return err
	}

	prepared, err := PrepareNonRevocation(rl, nonRevocationVerifyKey)
	if err != nil {
		return err
	}
	return prepared.VerifyLinked(signature.Proof, pubWit.Vector().(fr.Vector)[1:], verifyKey)
}
