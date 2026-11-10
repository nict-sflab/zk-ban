package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/bench/storage"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/test"
	"github.com/akakou/zk-ban/witness"
)

const LAMBDA = bench.BaseSubRevocation

func main() {
	core.MaxPeriod = bench.BasePeriod
	params := test.PrepareParams()

	result := make(storage.Result, 0)

	gsk, gpk, err := witness.RandomGroupKeyPair()
	test.PanicIfErr(err)

	now := time.Now().UnixNano() / int64(24*time.Hour)
	fmt.Printf("%v\n", now)

	fmt.Printf("gsk: %v\n", len(gsk.Bytes()))
	fmt.Printf("gpk: %v\n", len(gpk.Bytes()))

	storage.StoreBufSize("gsk", "baseline", "baseline", gsk.Bytes(), result)
	storage.StoreBufSize("gpk", "baseline", "baseline", gpk.Bytes(), result)

	rl := test.EmptyRevocationList()
	joinCircuit, signCircuit, updateCircuit, nonRevocationCircuit := test.PrepareCircuit(rl, params.GPK)

	storage.StoreCircuitObjectSize("join", "baseline", joinCircuit, result)
	storage.StoreCircuitObjectSize("sign-only", "baseline", signCircuit, result)
	storage.StoreCircuitObjectSize("non-revocation", "baseline", nonRevocationCircuit.SnarkParams, result)

	for _, kind := range []string{"cs", "pk", "vk"} {
		total := result["baseline"]["sign-only"][kind] + result["baseline"]["non-revocation"][kind]
		storage.StoreSize(kind, "sign", "baseline", total, result)
	}

	joinReq, usk, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
	test.PanicIfErr(err)

	storage.StoreBufSize("usk: ", "baseline", "baseline", usk.Number.Bytes(), result)
	storage.StoreBufSize("upk: ", "baseline", "baseline", joinReq.UserPublicKey.Number.Bytes(), result)
	storage.StoreWritableSize("join proof", "baseline", "baseline", joinReq.Proof, result)

	cred, err := params.GSK.IssueCredential(params.UPK)
	test.PanicIfErr(err)
	storage.StoreBufSize("cred", "baseline", "baseline", cred.Signature, result)

	nyms := test.EmptyRevokedNyms(LAMBDA)
	rl, err = params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)

	nonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, rl, nonRevocationCircuit)
	test.PanicIfErr(err)

	signature, err := zkban.Sign(
		params.M,
		params.CNT,
		params.Signer(),
		rl,
		params.GPK,
		signCircuit.Prover(),
		nonRevocationProofs,
		nonRevocationCircuit.VerifyKey,
	)
	test.PanicIfErr(err)

	req, err := zkban.RequestUpdate(
		params.NextPeriod,
		params.Signer(),
		rl,
		params.GPK,
		updateCircuit.Prover(),
		nonRevocationProofs,
		nonRevocationCircuit.VerifyKey,
	)
	test.PanicIfErr(err)

	storage.StoreBufSize("sigma", "baseline", "baseline", signature.Commit.Sigma.Bytes(), result)
	storage.StoreBufSize("nym", "baseline", "baseline", signature.Commit.Nym.Bytes(), result)

	signProof, err := json.Marshal(signature.Proof)
	test.PanicIfErr(err)

	updateProof, err := json.Marshal(req.Proof)
	test.PanicIfErr(err)

	storage.StoreBufSize("sign proof", "baseline", "baseline", signProof, result)
	storage.StoreBufSize("update proof", "baseline", "baseline", updateProof, result)

	// Non-revocation benchmark
	baseSessions := core.MaxSession
	core.MaxSession = 5

	runtime.GC()

	name := fmt.Sprintf("%d-%d", core.MaxPeriod, core.MaxSession)
	storage.BenchNonRevocation("baseline-circuit", name, name, result)

	core.MaxSession = baseSessions

	j, err := json.Marshal(result)
	test.PanicIfErr(err)

	fmt.Printf("%s", j)

	err = os.WriteFile("baseline-storage.json", j, 0o644)
	test.PanicIfErr(err)
}
