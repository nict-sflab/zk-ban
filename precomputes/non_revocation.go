package precomputes

import (
	"errors"

	gnarkprecomputes "github.com/akakou/gnark-precomputes"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
)

type NonRevocationCircuit struct {
	NonRevocationCircuit circuit.NonRevocationCircuit
}

func (c *NonRevocationCircuit) NonPrecomputables() []int { return []int{0} }

func (c *NonRevocationCircuit) Define(api frontend.API) error {
	return c.NonRevocationCircuit.Define(api)
}

// PreparedInputs contains the trusted precomputation for both required proofs.
type PreparedInputs[G1Jac any] struct {
	Protocol      G1Jac
	NonRevocation G1Jac
}

type preparedNonRevocationKey[Vector, G1Jac, Proof any] struct {
	gnarkprecomputes.PreparedVerifyingKey[Vector, G1Jac, Proof]
}

func (vk *preparedNonRevocationKey[Vector, G1Jac, Proof]) prepare(rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey) (G1Jac, error) {
	var zero G1Jac
	wit, err := circuit.NewPublicNonRevocationWitness(primitives.NewBigInt(0), rl, gpk)
	if err != nil {
		return zero, err
	}
	return vk.PreparePublicInputs(wit)
}

func (vk *preparedNonRevocationKey[Vector, G1Jac, Proof]) verify(prepare G1Jac, proof groth16.Proof, binding *primitives.BigInt) error {
	if proof == nil {
		return errors.New("missing non-revocation proof")
	}
	assign := &circuit.NonRevocationCircuit{
		Binder:         binding.Int,
		RevocationList: circuit.RevocationList{Version: 0},
	}
	assign.GroupPublicKey.A.X, assign.GroupPublicKey.A.Y = 0, 0
	wit, err := frontend.NewWitness(assign, snark.EcCurve.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	return vk.VerifyPrepared(proof, wit, prepare)
}
