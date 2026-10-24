package circuit

import (
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"

	"github.com/consensys/gnark/frontend"
)

const (
	PUBLIC_KEY      = witness.PUBLIC_KEY
	ONE_TIME_TICKET = witness.ONE_TIME_TICKET
)

type CredentialAuthInfo struct {
	Credential eddsa.Signature   `gnark:",secret"`
	Period     frontend.Variable `gnark:",public"`
}

type PublicKeyAuthInfo struct {
	UserPublicKey frontend.Variable `gnark:",public"`
	Period        frontend.Variable `gnark:",public"`
}

func authCredential(curve twistededwards.Curve, usk frontend.Variable, cred eddsa.Signature, period frontend.Variable, gpk eddsa.PublicKey) error {
	upk, err := snark.CircuitHash(curve.API(), period, PUBLIC_KEY, usk)
	if err != nil {
		return err
	}

	return verifySignature(curve, cred, upk, gpk)
}

func authPubKey(api frontend.API, info PublicKeyAuthInfo, usk frontend.Variable, name frontend.Variable) error {
	upk_dash, err := snark.CircuitHash(api, info.Period, name, usk)
	if err != nil {
		return err
	}

	api.AssertIsEqual(info.UserPublicKey, upk_dash)

	return nil
}
