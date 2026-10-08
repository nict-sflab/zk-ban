package circuit

import (
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
)

// NonRevocationCircuit binds the unrevoked secret key to Hash(period, tag, usk).
// The primary signature or update proof authenticates the period and tag context.
type NonRevocationCircuit struct {
	UserSecretKey  frontend.Variable `gnark:",secret"`
	Tag            frontend.Variable `gnark:",secret"`
	Period         frontend.Variable `gnark:",secret"`
	Hash           frontend.Variable `gnark:",public"`
	RevocationList RevocationList
}

func (circuit *NonRevocationCircuit) Define(api frontend.API) error {
	hash, err := snark.CircuitHash(api, circuit.Period, circuit.Tag, circuit.UserSecretKey)
	if err != nil {
		return err
	}
	api.AssertIsEqual(hash, circuit.Hash)
	return circuit.RevocationList.CheckRevocation(circuit.UserSecretKey, api)
}

func NewNonRevocationWitness(hash *primitives.BigInt, period, tag int64, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList) (witness.Witness, error) {
	return frontend.NewWitness(&NonRevocationCircuit{
		UserSecretKey:  usk.Number.Int,
		Period:         period,
		Tag:            tag,
		Hash:           hash.Int,
		RevocationList: NewRevocationListAssigned(rl),
	}, snark.EcCurve.ScalarField())
}

func NewPublicNonRevocationWitness(hash *primitives.BigInt, rl zkbanw.RevocationList) (witness.Witness, error) {
	return frontend.NewWitness(&NonRevocationCircuit{
		Hash:           hash.Int,
		RevocationList: NewRevocationListAssigned(rl),
	}, snark.EcCurve.ScalarField(), frontend.PublicOnly())
}
