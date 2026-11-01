package zkban

import (
	"errors"
	"linkg16"

	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

func proveLinked(proof groth16.Proof, public witness.Witness, usk *zkbanw.UserSecretKey, rl zkbanw.RevocationList, key groth16.VerifyingKey, periods []*groth16bls.Proof, nonRevocationKey *snark.NonRevocationVerifyingKey) (*linkg16.Proof, error) {
	if len(periods) != len(rl.Entries) {
		return nil, errors.New("non-revocation proof count does not match revocation list")
	}
	prepared, err := PrepareNonRevocation(rl, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	proofs := make([]*groth16bls.Proof, 1+len(periods))
	proofs[0] = proof.(*groth16bls.Proof)
	copy(proofs[1:], periods)
	keys := make([]*groth16bls.VerifyingKey, len(proofs))
	keys[0] = key.(*groth16bls.VerifyingKey)
	copy(keys[1:], prepared.keys)
	known := make([][]fr.Element, len(proofs))
	known[0] = public.Vector().(fr.Vector)[1:]
	copy(known[1:], prepared.known)
	var hidden fr.Element
	hidden.SetBigInt(&usk.Number.Int)
	return linkg16.Link([]fr.Element{hidden}, proofs, keys, known)
}

func (prepared *PreparedNonRevocation) VerifyLinked(proof *linkg16.Proof, public fr.Vector, key groth16.VerifyingKey) error {
	keys := make([]*groth16bls.VerifyingKey, 1+len(prepared.keys))
	keys[0] = key.(*groth16bls.VerifyingKey)
	copy(keys[1:], prepared.keys)
	known := make([][]fr.Element, len(keys))
	known[0] = public
	copy(known[1:], prepared.known)
	return linkg16.Verify(proof, keys, known)
}
