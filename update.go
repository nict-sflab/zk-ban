package zkban

import (
	"linkg16"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type UpdateRequest struct {
	PublicKey    *zkbanw.UserPublicKey
	UpdateTicket *zkbanw.OneTimeTicket
	Proof        *linkg16.Proof
}

func RequestUpdate(nextPeriod int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, prover *snark.SnarkProver, nonRevocationProofs []*groth16bls.Proof, nonRevocationKey *snark.NonRevocationVerifyingKey) (*UpdateRequest, error) {
	ticket, err := signer.UserSecretKey.OneTimeTicket(signer.Period)
	if err != nil {
		return nil, err
	}

	nextPublicKey, err := signer.UserSecretKey.PublicKey(nextPeriod)
	if err != nil {
		return nil, err
	}

	wit, err := circuit.NewUpdateCircuitWitness(nextPeriod, nextPublicKey, ticket, signer, gpk)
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
	updateReq := UpdateRequest{
		Proof:        linked,
		PublicKey:    nextPublicKey,
		UpdateTicket: ticket,
	}

	return &updateReq, nil
}

func (request *UpdateRequest) Verify(nextPeriod int64, lastPeriod int64, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, verifyKey groth16.VerifyingKey, nonRevocationVerifyKey *snark.NonRevocationVerifyingKey) error {
	pubWit, err := circuit.NewPublicUpdateCircuitWitness(nextPeriod, request.PublicKey, request.UpdateTicket, lastPeriod, gpk)
	if err != nil {
		return err
	}

	prepared, err := PrepareNonRevocation(rl, nonRevocationVerifyKey)
	if err != nil {
		return err
	}
	return prepared.VerifyLinked(request.Proof, pubWit.Vector().(fr.Vector)[1:], verifyKey)
}
