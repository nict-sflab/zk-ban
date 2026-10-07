package zkban

import (
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

type UpdateRequest struct {
	PublicKey          *zkbanw.UserPublicKey
	UpdateTicket       *zkbanw.OneTimeTicket
	Proof              groth16.Proof
	NonRevocationProof groth16.Proof
}

func RequestUpdate(nextPeriod int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, prover, nonRevocationProver *snark.SnarkProver) (*UpdateRequest, error) {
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

	nonRevocationProof, err := ProveNonRevocation(ticket.Number, signer.Period, 0, circuit.TicketBinding, signer.UserSecretKey, rl, nonRevocationProver)
	if err != nil {
		return nil, err
	}
	updateReq := UpdateRequest{
		Proof:              proof,
		PublicKey:          nextPublicKey,
		UpdateTicket:       ticket,
		NonRevocationProof: nonRevocationProof,
	}

	return &updateReq, nil
}

func (request *UpdateRequest) Verify(nextPeriod int64, lastPeriod int64, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey, verifyKey, nonRevocationVerifyKey groth16.VerifyingKey) error {
	pubWit, err := circuit.NewPublicUpdateCircuitWitness(nextPeriod, request.PublicKey, request.UpdateTicket, lastPeriod, gpk)
	if err != nil {
		return err
	}

	if err = groth16.Verify(request.Proof, verifyKey, pubWit); err != nil {
		return err
	}
	return VerifyNonRevocation(request.NonRevocationProof, request.UpdateTicket.Number, lastPeriod, circuit.TicketBinding, rl, nonRevocationVerifyKey)
}
