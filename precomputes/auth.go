package precomputes

import (
	"errors"
	"slices"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
)

type AuthCircuit struct {
	AuthCircuit circuit.SignCircuit
}

func (circuit *AuthCircuit) NonPrecomputables() []int {
	return []int{0, 1, 2, 3}
}

func (circuit *AuthCircuit) Define(api frontend.API) error {
	return circuit.AuthCircuit.Define(api)
}

type PreparedAuthVerifyingKey struct {
	key              *groth16_bls12381.VerifyingKey
	nonRevocationKey *snark.NonRevocationVerifyingKey
}

func NewAuthVerificationKeyBLS12381(gk groth16.VerifyingKey, nonRevocationKey *snark.NonRevocationVerifyingKey) (*PreparedAuthVerifyingKey, error) {
	key, ok := gk.(*groth16_bls12381.VerifyingKey)
	if !ok {
		return nil, errors.New("LinkG16 requires BLS12-381")
	}
	return &PreparedAuthVerifyingKey{key: key, nonRevocationKey: nonRevocationKey}, nil
}

// PrecomputeVerify binds the prepared inputs to the period, revocation list, and
// group public key. Recompute them whenever any of these inputs changes.
func (vk *PreparedAuthVerifyingKey) PrecomputeVerify(
	period int64,
	rl zkbanw.RevocationList,
	gpk *zkbanw.GroupPublicKey,
) (*PreparedInputs, error) {
	assign := &circuit.SignCircuit{UserSecretKey: 0, Nym: 0, Signature: 0, Message: 0, Period: period}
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

func (vk *PreparedAuthVerifyingKey) VerifyPrepared(
	prepare PreparedInputs,
	message *primitives.BigInt,
	authRequest *zkban.Signature,
) error {
	public := slices.Clone(prepare.Protocol)
	public[0].SetBigInt(&authRequest.Commit.Nym.Int)
	public[1].SetBigInt(&authRequest.Commit.Sigma.Int)
	public[2].SetBigInt(&message.Int)
	return prepare.NonRevocation.VerifyLinked(authRequest.Proof, public, vk.key)
}
