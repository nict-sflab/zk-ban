package witness

import (
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
)

type SignCommit struct {
	Sigma *primitives.BigInt
	Nym   *primitives.BigInt
}

type Signer struct {
	UserSecretKey *UserSecretKey
	Credential    *Credential
	Period        int64
}

func (signer *Signer) CommitSign(m, r *primitives.BigInt, counter int64) (*SignCommit, error) {
	commit1, err := snark.CommitHash(&m.Int, &r.Int, &signer.UserSecretKey.Number.Int)
	if err != nil {
		return nil, err
	}

	commit2, err := signer.UserSecretKey.PseudoRandom(signer.Period, counter)
	if err != nil {
		return nil, err
	}

	return &SignCommit{Sigma: &primitives.BigInt{*commit1}, Nym: commit2}, nil
}

func (signer *Signer) PublicKey() (*UserPublicKey, error) {
	return signer.UserSecretKey.PublicKey(signer.Period)
}

func (signer *Signer) OneTimeTicket() (*OneTimeTicket, error) {
	return signer.UserSecretKey.OneTimeTicket(signer.Period)
}
