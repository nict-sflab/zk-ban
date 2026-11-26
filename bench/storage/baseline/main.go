package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/bench/storage"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	"github.com/akakou/zk-ban/witness"
)

func main() {
	settings, err := bench.Settings()
	test.PanicIfErr(err)

	basePeriod, baseSession := core.MaxPeriod, core.MaxSession
	defer func() {
		core.MaxPeriod, core.MaxSession = basePeriod, baseSession
	}()
	params := test.PrepareParams()
	result := make(storage.Result)

	joinCircuit, err := snark.InitSNARK(&circuit.JoinRequestCircuit{})
	test.PanicIfErr(err)
	updateCircuit, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	test.PanicIfErr(err)

	storage.StoreCircuitObjectSize("join", "baseline", joinCircuit, result)
	storage.StoreCircuitObjectSize("update-only", "baseline", updateCircuit, result)
	storage.StoreBufSize("gsk", "baseline", "baseline", params.GSK.Bytes(), result)
	storage.StoreBufSize("gpk", "baseline", "baseline", params.GPK.Bytes(), result)

	joinReq, usk, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
	test.PanicIfErr(err)

	storage.StoreBufSize("usk: ", "baseline", "baseline", usk.Number.Bytes(), result)
	storage.StoreBufSize("upk: ", "baseline", "baseline", joinReq.UserPublicKey.Number.Bytes(), result)
	storage.StoreWritableSize("join proof", "baseline", "baseline", joinReq.Proof, result)

	cred, err := params.GSK.IssueCredential(joinReq.UserPublicKey)
	test.PanicIfErr(err)
	storage.StoreBufSize("cred", "baseline", "baseline", cred.Signature, result)
	joinRequest, err := json.Marshal(joinReq)
	test.PanicIfErr(err)
	storage.StoreBufSize("join request", "baseline", "baseline", joinRequest, result)

	signCircuits := make(map[int]*snark.SnarkParams)
	syncCircuits := make(map[int]*snark.SyncParams)
	var authRL witness.RevocationList
	var lastRL string
	for _, setting := range settings {
		core.MaxPeriod, core.MaxSession = setting.T, setting.K
		circuitName := fmt.Sprintf("baseline-K%d", setting.K)
		signCircuit, syncCircuit := signCircuits[setting.K], syncCircuits[setting.K]
		if signCircuit == nil {
			runtime.GC()
			signCircuit, err = snark.InitSNARK(&precomputes.AuthCircuit{})
			test.PanicIfErr(err)
			syncSnark, err := snark.InitSNARK(circuit.NewSyncCircuit(params.GPK))
			test.PanicIfErr(err)
			syncCircuit, err = snark.NewSyncParams(syncSnark)
			test.PanicIfErr(err)
			signCircuits[setting.K], syncCircuits[setting.K] = signCircuit, syncCircuit

			storage.StoreCircuitObjectSize("sign-only", circuitName, signCircuit, result)
			storage.StoreCircuitObjectSize("sync", circuitName, syncSnark, result)
			for _, kind := range []string{"cs", "pk", "vk"} {
				storage.StoreSize(kind, "sign", circuitName, result[circuitName]["sign-only"][kind]+result[circuitName]["sync"][kind], result)
				storage.StoreSize(kind, "update", circuitName, result["baseline"]["update-only"][kind]+result[circuitName]["sync"][kind], result)
			}
		}

		rlName := fmt.Sprintf("baseline-%s-D%d-E%g-T%d-deltaL%d", setting.Service, setting.D, setting.E, setting.T, setting.NymCount)
		if rlName != lastRL {
			rl, err := params.GSK.GenerateRL(test.EmptyRevocationList(), test.EmptyRevokedNyms(setting.NymCount), 1)
			test.PanicIfErr(err)
			authRL = test.EmptyRevocationList()
			for i := range authRL.Entries {
				authRL.Entries[i].Period.SetInt64(rl.Entries[len(rl.Entries)-1].Period.Int64() + int64(i) + 1)
			}
			authRL, err = params.GSK.GenerateRL(authRL, test.EmptyRevokedNyms(setting.NymCount), 1)
			test.PanicIfErr(err)
			authRL.Entries = slices.Concat(rl.Entries, authRL.Entries)
			lastRL = rlName
		}
		syncProofs, err := zkban.SyncProves(params.USK, authRL, syncCircuit)
		test.PanicIfErr(err)
		signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), params.GPK, signCircuit.Prover(), syncProofs, syncCircuit.VerifyKey)
		test.PanicIfErr(err)
		req, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), params.GPK, updateCircuit.Prover(), syncProofs[:setting.T], syncCircuit.VerifyKey)
		test.PanicIfErr(err)

		family := fmt.Sprintf("baseline-%s-D%d-E%g-T%d-K%d", setting.Service, setting.D, setting.E, setting.T, setting.K)
		storage.StoreBufSize("sigma", "baseline", family, signature.Commit.Sigma.Bytes(), result)
		storage.StoreBufSize("nym", "baseline", family, signature.Commit.Nym.Bytes(), result)
		for name, value := range map[string]any{
			"sign proof":     signature.Proof,
			"update proof":   req.Proof,
			"sign request":   signature,
			"update request": req,
		} {
			encoded, err := json.Marshal(value)
			test.PanicIfErr(err)
			storage.StoreBufSize(name, "baseline", family, encoded, result)
		}
	}

	j, err := json.Marshal(result)
	test.PanicIfErr(err)

	fmt.Printf("%s", j)

	err = os.WriteFile("baseline-storage.json", j, 0o644)
	test.PanicIfErr(err)
}
