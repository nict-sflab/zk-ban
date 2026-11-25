package zkban

import (
	"linkg16"

	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

func proveLinked(proof groth16.Proof, public witness.Witness, usk *zkbanw.UserSecretKey, key groth16.VerifyingKey, periods []*SyncProof, syncKey *snark.SyncVerifyingKey) (*linkg16.Proof, error) {
	proofs := make([]*groth16bls.Proof, 1+len(periods))
	proofs[0] = proof.(*groth16bls.Proof)
	keys := make([]*groth16bls.VerifyingKey, len(proofs))
	keys[0] = key.(*groth16bls.VerifyingKey)
	known := make([][]fr.Element, len(proofs))
	known[0] = public.Vector().(fr.Vector)[1:]
	for i, period := range periods {
		proofs[i+1] = period.Proof
		keys[i+1] = syncKey.Groth16
		known[i+1] = make([]fr.Element, 2)
		known[i+1][0].SetUint64(period.Version)
		known[i+1][1].SetBigInt(&period.Period.Int)
	}
	var hidden fr.Element
	hidden.SetBigInt(&usk.Number.Int)
	return linkg16.Link([]fr.Element{hidden}, proofs, keys, known)
}

func (prepared *PreparedSync) VerifyLinked(proof *linkg16.Proof, public fr.Vector, key groth16.VerifyingKey) error {
	keys := make([]*groth16bls.VerifyingKey, 1+len(prepared.keys))
	keys[0] = key.(*groth16bls.VerifyingKey)
	copy(keys[1:], prepared.keys)
	known := make([][]fr.Element, len(keys))
	known[0] = public
	copy(known[1:], prepared.known)
	return linkg16.Verify(proof, keys, known)
}
