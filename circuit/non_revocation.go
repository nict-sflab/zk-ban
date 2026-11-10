package circuit

import (
	"errors"
	"math/big"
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
const NonRevocationCircuitVersion byte = 11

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
	trees := make(map[int][]*big.Int)
	for counter := range assign.RevocationEntry.Accumulators {
		nym, err := usk.PseudoRandom(entry.Period.Int64(), int64(counter))
		if err != nil {
			return nil, err
		}
		groupIndex := sort.Search(len(entry.Accumulators), func(j int) bool {
			nyms := entry.Accumulators[j].Nyms
			return len(nyms) > 0 && nyms[len(nyms)-1] != nil && nyms[len(nyms)-1].Cmp(&nym.Int) >= 0
		})
		if groupIndex == len(entry.Accumulators) {
			return nil, errors.New("missing non-revocation accumulator")
		}
		accumulator := entry.Accumulators[groupIndex]
		tree, ok := trees[groupIndex]
		if !ok {
			tree, err = accumulator.MerkleTree()
			if err != nil {
				return nil, err
			}
			trees[groupIndex] = tree
		}
		pairIndex := sort.Search(len(accumulator.Nyms), func(k int) bool {
			return accumulator.Nyms[k].Cmp(&nym.Int) >= 0
		}) - 1
		if pairIndex < 0 {
			return nil, errors.New("missing non-revocation interval")
		}
		assigned := &assign.RevocationEntry.Accumulators[counter]
		assigned.Left, assigned.Right = accumulator.Nyms[pairIndex].Int, accumulator.Nyms[pairIndex+1].Int
		assigned.Index = pairIndex
		node := core.AccumulatorGroupSize + pairIndex
		for level := range core.AccumulatorDepth {
			assigned.Proof[level] = tree[node^1]
			node /= 2
		}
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
