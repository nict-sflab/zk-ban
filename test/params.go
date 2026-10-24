package test

import (
	"bytes"
	"fmt"
	"os"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
)

var TestKeyPath = "./"

func PanicIfErr(err error) {
	if err != nil {
		panic(err)
	}
}

type TestParams struct {
	GPK        *witness.GroupPublicKey
	GSK        *witness.GroupSecretKey
	UPK        *witness.UserPublicKey
	USK        *witness.UserSecretKey
	M          *primitives.BigInt
	Period     int64
	CNT        int64
	Cert       *witness.Credential
	NextPeriod int64
}

func (params *TestParams) Signer() *witness.Signer {
	signer := witness.Signer{
		UserSecretKey: params.USK,
		Credential:    params.Cert,
		Period:        params.Period,
	}

	return &signer
}

func PrepareCircuit(rl witness.RevocationList, gpk *witness.GroupPublicKey) (*snark.SnarkParams, *snark.SnarkParams, *snark.SnarkParams, *snark.SnarkParams) {
	var err error
	var joinSnark *snark.SnarkParams = nil
	var signSnark *snark.SnarkParams = nil

	joinSnark, err = snark.InitSNARK(&circuit.JoinRequestCircuit{})
	PanicIfErr(err)

	signSnark, err = snark.InitSNARK(&circuit.SignCircuit{})
	PanicIfErr(err)

	updateSnark, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	PanicIfErr(err)
	nonRevocationSnark, err := snark.InitSNARK(circuit.NewNonRevocationCircuit(rl, gpk))
	PanicIfErr(err)

	return joinSnark, signSnark, updateSnark, nonRevocationSnark
}

type fileReader struct{}

func (*fileReader) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(name)
}

func PrepareUpdateKey(rlSize witness.RevocationListSize, _ string, gpk *witness.GroupPublicKey) (*snark.SnarkProver, *snark.SnarkProver, *snark.SizedSnarkVerifier) {
	rl := witness.EmptyRevocationList(rlSize)
	updateSnark, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	PanicIfErr(err)
	nonRevocationSnark, err := snark.InitSNARK(circuit.NewNonRevocationCircuit(rl, gpk))

	PanicIfErr(err)

	return updateSnark.Prover(), nonRevocationSnark.Prover(), &snark.SizedSnarkVerifier{
		RLSize:                 rlSize,
		VerifyKey:              &updateSnark.VerifyKey,
		NonRevocationVerifyKey: &nonRevocationSnark.VerifyKey,
	}
}

func PrepareKeyIfNotExist(rlSize witness.RevocationListSize, name string, gpk *witness.GroupPublicKey) {
	dump.KeyPath = TestKeyPath

	metadataFileName := dump.FileName(name, "update", dump.MetaFileNameFormat, nil)

	fmt.Printf("search key at %s\n", metadataFileName)
	_, err := os.Stat(metadataFileName)
	_, nonRevocationErr := os.Stat(dump.FileName(name, "non-revocation", dump.CircuitFileNameFormat, nil))
	fixedKey, fixedKeyErr := os.ReadFile(dump.FileName(name, "non-revocation", dump.CircuitFileNameFormat, nil) + ".gpk")
	if err != nil || nonRevocationErr != nil || fixedKeyErr != nil || !bytes.Equal(fixedKey, append([]byte{circuit.NonRevocationCircuitVersion}, gpk.Bytes()...)) {
		fmt.Println("compile")
		dump.DumpUpdateKeys(name, rlSize, gpk, dump.DumpUnsafeKeys)
	} else {
		fmt.Println("compile skip")
	}

}

func PrepareUpdateKeyCached(rlSize witness.RevocationListSize, name string, gpk *witness.GroupPublicKey) (*snark.SnarkProver, *snark.SnarkProver, *snark.SizedSnarkVerifier) {
	dump.KeyPath = TestKeyPath
	PrepareKeyIfNotExist(rlSize, name, gpk)

	pk, err := load.LoadUserKey(name, "update")
	PanicIfErr(err)
	nr, err := load.LoadUserKey(name, "non-revocation")
	PanicIfErr(err)

	vk, err := load.LoadGroupManagerUpdateKey(name)
	PanicIfErr(err)

	return pk, nr, vk
}

func PrepareParams() TestParams {
	gsk, gpk, err := witness.RandomGroupKeyPair()
	PanicIfErr(err)

	period := int64(20240101)
	nextPeriod := int64(20250101)
	var usk = &witness.UserSecretKey{
		primitives.RandBigInt(),
	}

	upk, err := usk.PublicKey(period)
	PanicIfErr(err)

	m := witness.MimcInitBigInt()

	cnt := int64(2)

	cert, err := gsk.IssueCredential(upk)
	PanicIfErr(err)

	return TestParams{
		GPK:        gpk,
		GSK:        gsk,
		USK:        usk,
		UPK:        upk,
		M:          m,
		CNT:        cnt,
		Period:     period,
		Cert:       cert,
		NextPeriod: nextPeriod,
	}
}

func EmptyRevokedNyms(rlSize witness.RevocationListSize) [][]*primitives.BigInt {
	periodCount := len(rlSize)
	nyms := make([][]*primitives.BigInt, periodCount)
	for i, count := range rlSize {
		nyms[i] = make([]*primitives.BigInt, count)
		for j := range nyms[i] {
			nym := int64(j + 1)
			nyms[i][j] = primitives.NewBigInt(nym)
		}
	}
	return nyms
}

func EmptyUniformRevocationList(periodSize, nymNum int) witness.RevocationList {
	rlSize := witness.MakeUniformRLSizeFromTotal(periodSize, nymNum)
	return witness.EmptyRevocationList(rlSize)
}

func EmptyProportionalRevocationList(periodSize, nymNum int) witness.RevocationList {
	rlSize := witness.MakeProportionalRLSizeFromTotal(periodSize, nymNum)

	return witness.EmptyRevocationList(rlSize)
}

const GaussianStandarDeviationDiv = 4

func EmptyGaussianRevocationListSize(periodSize, nymNum int) witness.RevocationListSize {
	sd := float64(periodSize) / GaussianStandarDeviationDiv
	rlSize := witness.MakeGaussianRLSizeFromTotal(periodSize, nymNum, sd)
	return rlSize
}

func EmptyGaussianRevocationList(periodSize, nymNum int) witness.RevocationList {
	rlSize := EmptyGaussianRevocationListSize(periodSize, nymNum)
	return witness.EmptyRevocationList(rlSize)
}
