package circuit

import (
	"sort"

	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type NonRevocationCircuit struct {
	UserSecretKey frontend.Variable `gnark:",secret"`
	Tag           frontend.Variable `gnark:",secret"`
	Period        frontend.Variable `gnark:",secret"`
	Credential    eddsa.Signature   `gnark:",secret"`

	Binder         frontend.Variable `gnark:",public"`
	GroupPublicKey eddsa.PublicKey   `gnark:",public"`
	RevocationList RevocationList
}

func (circuit *NonRevocationCircuit) Define(api frontend.API) error {
	if err := authCredential(api, circuit.UserSecretKey, circuit.Credential, circuit.Period, circuit.GroupPublicKey); err != nil {
		return err
	}
	hash, err := snark.CircuitHash(api, circuit.Period, circuit.Tag, circuit.UserSecretKey)
	if err != nil {
		return err
	}
	api.AssertIsEqual(hash, circuit.Binder)
	return circuit.RevocationList.CheckRevocation(circuit.UserSecretKey, circuit.GroupPublicKey, api)
}

func NewNonRevocationWitness(hash *primitives.BigInt, tag int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey) (witness.Witness, error) {
	assign := &NonRevocationCircuit{
		UserSecretKey: signer.UserSecretKey.Number.Int,
		Period:        signer.Period, Tag: tag, Binder: hash.Int,
		RevocationList: NewRevocationListAssigned(rl),
	}
	assign.Credential.Assign(snark.TwistededwardsCurve, signer.Credential.Signature)
	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	for i, entry := range rl.Entries {
		for counter := range MaxSession {
			nym, err := signer.UserSecretKey.PseudoRandom(entry.Period.Int64(), int64(counter))
			if err != nil {
				return nil, err
			}
			j := sort.Search(len(entry.Accumulators), func(j int) bool {
				return entry.Accumulators[j].Right.Cmp(&nym.Int) >= 0
			})
			accumulator := entry.Accumulators[j]
			assigned := &assign.RevocationList.Entries[i].Accumulators[counter]
			assigned.Left = accumulator.Left.Int
			assigned.Right = accumulator.Right.Int
			assigned.Signature.Assign(snark.TwistededwardsCurve, accumulator.Signature)
		}
	}
	return frontend.NewWitness(assign, snark.EcCurve.ScalarField())
}

func NewPublicNonRevocationWitness(hash *primitives.BigInt, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey) (witness.Witness, error) {
	assign := &NonRevocationCircuit{
		Binder: hash.Int, RevocationList: NewRevocationListAssigned(rl),
	}
	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	return frontend.NewWitness(assign, snark.EcCurve.ScalarField(), frontend.PublicOnly())
}
