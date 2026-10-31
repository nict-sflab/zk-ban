package precomputes

import (
	"errors"
	"slices"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
)

type UpdateCircuit struct {
	UpdateCircuit circuit.UpdateCircuit
}

func (circuit *UpdateCircuit) NonPrecomputables() []int {
	return []int{0, 1, 3}
}

func (circuit *UpdateCircuit) Define(api frontend.API) error {
	return circuit.UpdateCircuit.Define(api)
}

type PreparedUpdateRequestVerifyingKey struct {
	key              *groth16_bls12381.VerifyingKey
	nonRevocationKey *snark.NonRevocationVerifyingKey
}

func NewUpdateVerificationKeyBLS12381(gk groth16.VerifyingKey, nonRevocationKey *snark.NonRevocationVerifyingKey) (*PreparedUpdateRequestVerifyingKey, error) {
	key, ok := gk.(*groth16_bls12381.VerifyingKey)
	if !ok {
		return nil, errors.New("LinkG16 requires BLS12-381")
	}
	return &PreparedUpdateRequestVerifyingKey{key: key, nonRevocationKey: nonRevocationKey}, nil
}

// PrecomputeVerify must be called again when the periods, list, or group key change.
func (vk *PreparedUpdateRequestVerifyingKey) PrecomputeVerify(
	next, current int64,
	rl zkbanw.RevocationList,
	gpk *zkbanw.GroupPublicKey,
) (*PreparedInputs, error) {
	assign := &circuit.UpdateCircuit{
		UserSecretKey: 0,
		CurrentInfo:   circuit.PublicKeyAuthInfo{UserPublicKey: 0, Period: current},
		NextInfo:      circuit.PublicKeyAuthInfo{UserPublicKey: 0, Period: next},
	}
	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	pubWit, err := frontend.NewWitness(assign, snark.EcCurve.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return nil, err
	}

	nr, err := zkban.PrepareNonRevocation(rl, vk.nonRevocationKey)
	if err != nil {
		return nil, err
	}
	return &PreparedInputs{Protocol: pubWit.Vector().(fr.Vector)[1:], NonRevocation: nr}, nil
}

func (vk *PreparedUpdateRequestVerifyingKey) VerifyPrepared(
	prepare PreparedInputs,
	updateRequest *zkban.UpdateRequest,
) error {
	public := slices.Clone(prepare.Protocol)
	public[0].SetBigInt(&updateRequest.UpdateTicket.Number.Int)
	public[2].SetBigInt(&updateRequest.PublicKey.Number.Int)
	return prepare.NonRevocation.VerifyLinked(updateRequest.Proof, public, vk.key)
}
