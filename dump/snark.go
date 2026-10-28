package dump

import (
	"encoding/json"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
)

func Prepare[T frontend.Circuit](c T) ([]byte, []byte, error) {
	cc, err := snark.InitSNARK(c)
	if err != nil {
		return nil, nil, err
	}

	verifierBuf, err := json.Marshal(&cc.VerifyKey)
	if err != nil {
		return nil, nil, err
	}

	prover := snark.SnarkProver{
		VerifyKey:        cc.VerifyKey,
		ConstraintSystem: cc.ConstraintSystem,
		ProveKey:         cc.ProveKey,
	}

	proverBuf, err := json.Marshal(&prover)
	if err != nil {
		return nil, nil, err
	}

	return proverBuf, verifierBuf, nil
}

func JoinRequestCircuit() ([]byte, []byte, error) {
	return Prepare(&circuit.JoinRequestCircuit{})
}

func SignCircuit() ([]byte, []byte, error) {
	return Prepare(&circuit.SignCircuit{})
}

func MakeUpdateCircuit() ([]byte, []byte, error) {
	return Prepare(&circuit.UpdateCircuit{})
}

func MakeNonRevocationCircuit(gpk *witness.GroupPublicKey) ([]byte, []byte, error) {
	cc, err := snark.InitSNARK(circuit.NewNonRevocationCircuit(gpk))
	if err != nil {
		return nil, nil, err
	}

	verifier := snark.SizedSnarkVerifier{
		VerifyKey: &cc.VerifyKey,
		RLSize:    [2]int{core.MaxPeriod, core.MaxSession},
	}

	verifierBuf, err := json.Marshal(&verifier)
	if err != nil {
		return nil, nil, err
	}

	prover := snark.SnarkProver{
		VerifyKey:        cc.VerifyKey,
		ConstraintSystem: cc.ConstraintSystem,
		ProveKey:         cc.ProveKey,
	}

	proverBuf, err := json.Marshal(&prover)
	if err != nil {
		return nil, nil, err
	}

	return proverBuf, verifierBuf, nil
}
