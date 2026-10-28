package circuit

import (
	"errors"
	"sort"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// Bump this when the circuit changes to invalidate cached setup keys.
const NonRevocationCircuitVersion byte = 1

type NonRevocationCircuit struct {
	UserSecretKey frontend.Variable `gnark:",secret"`
	Tag           frontend.Variable `gnark:",secret"`
	Period        frontend.Variable `gnark:",secret"`
	Credential    eddsa.Signature   `gnark:",secret"`

	Binder         frontend.Variable `gnark:",public"`
	GroupPublicKey eddsa.PublicKey   `gnark:",public"`
	RevocationList RevocationList

	fixedGroupPublicKey eddsa.PublicKey `gnark:"-"`
}

func NewNonRevocationCircuit(rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey) *NonRevocationCircuit {
	circuit := &NonRevocationCircuit{RevocationList: NewRevocationListAssigned(rl)}
	circuit.fixedGroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	return circuit
}

func (circuit *NonRevocationCircuit) Define(api frontend.API) error {
	if circuit.fixedGroupPublicKey.A.X == nil || circuit.fixedGroupPublicKey.A.Y == nil {
		return errors.New("non-revocation circuit requires a fixed group public key")
	}
	api.AssertIsEqual(circuit.GroupPublicKey.A.X, circuit.fixedGroupPublicKey.A.X)
	api.AssertIsEqual(circuit.GroupPublicKey.A.Y, circuit.fixedGroupPublicKey.A.Y)
	curve, err := twistededwards.NewEdCurve(api, snark.TwistededwardsCurve)
	if err != nil {
		return err
	}
	sharedCurve := &signatureCurve{
		Curve: curve,
		base:  signatureTable(curve, twistededwards.Point{X: curve.Params().Base[0], Y: curve.Params().Base[1]}),
		key:   signatureTable(curve, curve.Neg(circuit.fixedGroupPublicKey.A)),
	}
	if err := authCredential(sharedCurve, circuit.UserSecretKey, circuit.Credential, circuit.Period, circuit.fixedGroupPublicKey); err != nil {
		return err
	}
	hash, err := snark.CircuitHash(api, circuit.Period, circuit.Tag, circuit.UserSecretKey)
	if err != nil {
		return err
	}
	api.AssertIsEqual(hash, circuit.Binder)
	return circuit.RevocationList.CheckRevocation(circuit.UserSecretKey, circuit.fixedGroupPublicKey, sharedCurve)
}

func NewNonRevocationWitness(hash *primitives.BigInt, tag int64, signer *zkbanw.Signer, rl zkbanw.RevocationList, gpk *zkbanw.GroupPublicKey) (witness.Witness, error) {
	assign := &NonRevocationCircuit{
		UserSecretKey: signer.UserSecretKey.Number.Int,
		Period:        signer.Period, Tag: tag, Binder: hash.Int,
		RevocationList: NewRevocationListAssigned(rl),
	}
	assign.Credential.Assign(snark.TwistededwardsCurve, signer.Credential.Signature)
	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	for i := range core.MaxPeriod {
		entry := rl.Entries[i]

		for counter := range core.MaxSession {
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
