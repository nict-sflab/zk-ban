package circuit

import (
	"github.com/consensys/gnark/std/signature/eddsa"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
)

type SignCircuit struct {
	UserSecretKey  frontend.Variable `gnark:",public"`
	Credential     eddsa.Signature   `gnark:",secret"`
	Random         frontend.Variable `gnark:",secret"`
	Counter        frontend.Variable `gnark:",secret"`
	Nym            frontend.Variable `gnark:",public"`
	Signature      frontend.Variable `gnark:",public"`
	Message        frontend.Variable `gnark:",public"`
	Period         frontend.Variable `gnark:",public"`
	GroupPublicKey eddsa.PublicKey   `gnark:",public"`
}

func (circuit *SignCircuit) Define(api frontend.API) error {
	err := authCredential(
		api,
		circuit.UserSecretKey,
		circuit.Credential,
		circuit.Period,
		circuit.GroupPublicKey)

	if err != nil {
		return err
	}

	signature, err := snark.CircuitHash(api, circuit.Message, circuit.Random, circuit.UserSecretKey)
	if err != nil {
		return err
	}

	nym, err := snark.CircuitHash(api, circuit.Period, circuit.Counter, circuit.UserSecretKey)
	if err != nil {
		return err
	}

	api.AssertIsLessOrEqual(circuit.Counter, core.MaxSession-1)

	api.AssertIsEqual(circuit.Signature, signature)
	api.AssertIsEqual(circuit.Nym, nym)

	return nil
}

func NewSignWitness(m, r *primitives.BigInt, counter int64, commit *zkbanw.SignCommit, signer *zkbanw.Signer, gpk *zkbanw.GroupPublicKey) (witness.Witness, error) {
	assign := &SignCircuit{
		UserSecretKey: signer.UserSecretKey.Number.Int,
		Period:        signer.Period,
		Counter:       counter,
		Message:       m.Int,
		Random:        r.Int,
		Signature:     commit.Sigma.Int,
		Nym:           commit.Nym.Int,
	}

	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	assign.Credential.Assign(snark.TwistededwardsCurve, signer.Credential.Signature)

	return frontend.NewWitness(assign, snark.EcCurve.ScalarField())
}

func NewPublicSignWitness(m *primitives.BigInt, commit *zkbanw.SignCommit, period int64, gpk *zkbanw.GroupPublicKey) (witness.Witness, error) {
	assign := &SignCircuit{UserSecretKey: 0, Nym: commit.Nym.Int, Signature: commit.Sigma.Int, Message: m.Int, Period: period}
	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	return frontend.NewWitness(assign, snark.EcCurve.ScalarField(), frontend.PublicOnly())
}
