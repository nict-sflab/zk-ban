package circuit

import (
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type UpdateCircuit struct {
	UserSecretKey  frontend.Variable `gnark:",secret"`
	Credential     eddsa.Signature   `gnark:",secret"`
	CurrentInfo    PublicKeyAuthInfo
	NextInfo       PublicKeyAuthInfo
	GroupPublicKey eddsa.PublicKey `gnark:",public"`
}

func (circuit *UpdateCircuit) Define(api frontend.API) error {
	curve, err := twistededwards.NewEdCurve(api, snark.TwistededwardsCurve)
	if err != nil {
		return err
	}
	err = authCredential(&signatureCurve{Curve: curve}, circuit.UserSecretKey, circuit.Credential, circuit.CurrentInfo.Period, circuit.GroupPublicKey)
	if err != nil {
		return err
	}

	err = authPubKey(api, circuit.NextInfo, circuit.UserSecretKey, PUBLIC_KEY)
	if err != nil {
		return err
	}

	return nil
}

func NewUpdateCircuitWitness(
	nextPeriod int64,
	nextPublicKey *zkbanw.UserPublicKey,
	ticket *zkbanw.OneTimeTicket,
	signer *zkbanw.Signer,
	gpk *zkbanw.GroupPublicKey,
) (witness.Witness, error) {
	assign := &UpdateCircuit{
		UserSecretKey: signer.UserSecretKey.Number.Int,
		CurrentInfo: PublicKeyAuthInfo{
			Period:        signer.Period,
			UserPublicKey: ticket.Number.Int,
		},
		NextInfo: PublicKeyAuthInfo{
			Period:        nextPeriod,
			UserPublicKey: nextPublicKey.Number.Int,
		},
	}

	assign.GroupPublicKey.Assign(snark.TwistededwardsCurve, gpk.Bytes())
	assign.Credential.Assign(snark.TwistededwardsCurve, signer.Credential.Signature)

	return frontend.NewWitness(assign, snark.EcCurve.ScalarField())
}

func NewPublicUpdateCircuitWitness(
	nextPeriod int64,
	nextPublicKey *zkbanw.UserPublicKey,
	updateTicket *zkbanw.OneTimeTicket,
	lastPeriod int64,
	gpk *zkbanw.GroupPublicKey,
) (witness.Witness, error) {
	wit, err := NewUpdateCircuitWitness(nextPeriod, nextPublicKey, updateTicket, &zkbanw.Signer{
		UserSecretKey: &zkbanw.UserSecretKey{
			primitives.NewBigInt(0),
		},
		Credential: &zkbanw.Credential{
			Signature: make([]byte, 32),
		},
		Period: lastPeriod,
	}, gpk)

	if err != nil {
		return nil, err
	}

	return wit.Public()
}
