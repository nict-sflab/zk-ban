package circuit

import (
	"errors"
	"sort"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// Bump this when the circuit changes to invalidate cached setup keys.
const NonRevocationCircuitVersion byte = 8

type NonRevocationCircuit struct {
	// This first public wire is hidden by LinkG16 and shared across periods.
	UserSecretKey frontend.Variable `gnark:",public"`

	RevocationEntry RevocationEntry

	GroupPublicKey eddsa.PublicKey `gnark:"-"`
}

func NewNonRevocationCircuit(gpk *zkbanw.GroupPublicKey) *NonRevocationCircuit {
	circuit := &NonRevocationCircuit{}
	circuit.RevocationEntry.Accumulators = make([]Accumulator, core.MaxSession)
	circuit.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	return circuit
}

func (circuit *NonRevocationCircuit) Define(api frontend.API) error {
	if circuit.GroupPublicKey.A.X == nil || circuit.GroupPublicKey.A.Y == nil {
		return errors.New("non-revocation circuit requires a fixed group public key")
	}
	curve, err := twistededwards.NewEdCurve(api, snark.TwistededwardsCurve)
	if err != nil {
		return err
	}
	sharedCurve := &signatureCurve{
		Curve: curve,
		base:  signatureTable(curve, twistededwards.Point{X: curve.Params().Base[0], Y: curve.Params().Base[1]}),
		key:   signatureTable(curve, curve.Neg(circuit.GroupPublicKey.A)),
	}
	return circuit.RevocationEntry.CheckRevocation(circuit.UserSecretKey, circuit.GroupPublicKey, sharedCurve)
}

func NewNonRevocationWitness(usk *zkbanw.UserSecretKey, entry zkbanw.RevocationEntry) (witness.Witness, error) {
	assign := &NonRevocationCircuit{
		UserSecretKey:   usk.Number.Int,
		RevocationEntry: NewRevocationEntryAssigned(entry),
	}
	for counter := range assign.RevocationEntry.Accumulators {
		nym, err := usk.PseudoRandom(entry.Period.Int64(), int64(counter))
		if err != nil {
			return nil, err
		}
		j := sort.Search(len(entry.Accumulators), func(j int) bool {
			return entry.Accumulators[j].Right.Cmp(&nym.Int) >= 0
		})
		if j == len(entry.Accumulators) {
			return nil, errors.New("missing non-revocation accumulator")
		}
		accumulator := entry.Accumulators[j]
		assigned := &assign.RevocationEntry.Accumulators[counter]
		assigned.Left, assigned.Right = accumulator.Left.Int, accumulator.Right.Int
		assigned.Signature.Assign(snark.TwistededwardsCurve, accumulator.Signature)
	}
	return frontend.NewWitness(assign, snark.EcCurve.ScalarField())
}

func NewPublicNonRevocationWitness(entry zkbanw.RevocationEntry) (witness.Witness, error) {
	assign := &NonRevocationCircuit{
		UserSecretKey: 0, RevocationEntry: NewRevocationEntryAssigned(entry),
	}
	return frontend.NewWitness(assign, snark.EcCurve.ScalarField(), frontend.PublicOnly())
}
