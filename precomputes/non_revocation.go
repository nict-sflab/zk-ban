package precomputes

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

type PreparedInputs struct {
	Protocol      fr.Vector
	NonRevocation *zkban.PreparedNonRevocation
}
