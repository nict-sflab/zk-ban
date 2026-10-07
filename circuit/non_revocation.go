package circuit

import (
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
)

const (
	NymBinding = iota
	TicketBinding
)

// NonRevocationCircuit proves that the secret key behind Binding is not revoked.
// Binding is the authentication nym or the update ticket, selected by BindingType.
// Both the type and period are public, so the verifier chooses the context.
type NonRevocationCircuit struct {
	UserSecretKey  frontend.Variable `gnark:",secret"`
	Counter        frontend.Variable `gnark:",secret"`
	Binding        frontend.Variable `gnark:",public"`
	Period         frontend.Variable `gnark:",public"`
	BindingType    frontend.Variable `gnark:",public"`
	RevocationList RevocationList
}

func (c *NonRevocationCircuit) Define(api frontend.API) error {
	api.AssertIsBoolean(c.BindingType)
	api.AssertIsLessOrEqual(c.Counter, MaxSession-1)
	// Ticket proofs use a canonical zero counter; nym counters remain private.
	api.AssertIsEqual(api.Mul(c.BindingType, c.Counter), 0)

	sessionTag := SessionTag(api, c.Period, c.Counter)
	nym, err := snark.CircuitHash(api, sessionTag, c.UserSecretKey)
	if err != nil {
		return err
	}
	ticket, err := snark.CircuitHash(api, ONE_TIME_TICKET, c.Period, c.UserSecretKey)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Binding, api.Select(c.BindingType, ticket, nym))
	return c.RevocationList.CheckRevocation(c.UserSecretKey, api)
}

func NewNonRevocationWitness(binding *primitives.BigInt, period, counter int64, bindingType int, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList) (witness.Witness, error) {
	return frontend.NewWitness(&NonRevocationCircuit{
		UserSecretKey:  usk.Number.Int,
		Counter:        counter,
		Binding:        binding.Int,
		Period:         period,
		BindingType:    bindingType,
		RevocationList: NewRevocationListAssigned(rl),
	}, snark.EcCurve.ScalarField())
}

func NewPublicNonRevocationWitness(binding *primitives.BigInt, period int64, bindingType int, rl zkbanw.RevocationList) (witness.Witness, error) {
	return frontend.NewWitness(&NonRevocationCircuit{
		Binding:        binding.Int,
		Period:         period,
		BindingType:    bindingType,
		RevocationList: NewRevocationListAssigned(rl),
	}, snark.EcCurve.ScalarField(), frontend.PublicOnly())
}
