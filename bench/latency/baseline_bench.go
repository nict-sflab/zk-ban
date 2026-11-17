package latency

import (
	"fmt"
	"runtime"
	"slices"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	"github.com/akakou/zk-ban/witness"
)

var NoParallel = false
var SkipVerify = false
var OnlySync = false
var Name = ""

type baselineCircuits struct {
	sign, update, nonRevocation *snark.SnarkParams
	name                        string
}

func BenchmarkBaseline(b usefulbench.Benchmarker) {
	benchmarkBaselineRun(b, true, true)
}

func BenchmarkBaselineClient(b usefulbench.Benchmarker) {
	benchmarkBaselineRun(b, true, false)
}

func BenchmarkBaselineServer(b usefulbench.Benchmarker) {
	benchmarkBaselineRun(b, false, true)
}

func benchmarkBaselineRun(b usefulbench.Benchmarker, client, server bool) {
	settings, err := bench.Settings()
	test.PanicIfErr(err)

	basePeriod, baseSession := core.MaxPeriod, core.MaxSession
	defer func() {
		core.MaxPeriod, core.MaxSession = basePeriod, baseSession
	}()
	params := test.PrepareParams()
	dump.KeyPath = test.TestKeyPath
	suffix := ""
	if Name != "" {
		suffix = "-" + Name
	}
	var signCircuit, updateCircuit *snark.SnarkParams
	if !OnlySync {
		signCircuit, updateCircuit = benchmarkFixed(&params, b, "baseline"+suffix, client, server)
	}
	circuitsByK := make(map[int]*baselineCircuits)
	seenBaseline := make(map[string]bool)
	seenVerify := make(map[string]bool)
	seenSync := make(map[bench.Setting]bool)
	var rl witness.RevocationList
	var lastRL string
	for _, setting := range settings {
		if seenSync[setting] {
			continue
		}
		seenSync[setting] = true
		runtime.GC()
		core.MaxPeriod, core.MaxSession = setting.T, setting.K
		rlKey := fmt.Sprintf("baseline-%s-D%d-E%g-T%d-deltaL%d%s", setting.Service, setting.D, setting.E, setting.T, setting.NymCount, suffix)
		if rlKey != lastRL {
			rl = benchmarkRL(&params, b, rlKey, setting.NymCount, server)
			lastRL = rlKey
		}
		circuits := circuitsByK[setting.K]
		newCircuit := circuits == nil
		if newCircuit {
			circuits = &baselineCircuits{
				sign: signCircuit, update: updateCircuit,
				name: fmt.Sprintf("baseline-K%d%s", setting.K, suffix),
			}
			circuits.nonRevocation, err = snark.InitSNARK(circuit.NewNonRevocationCircuit(params.GPK))
			test.PanicIfErr(err)
			dump.DumpUnsafeKeys(circuits.name, "non-revocation", circuits.nonRevocation)
			circuitsByK[setting.K] = circuits
		}
		nonRevocationParams, err := snark.NewNonRevocationParams(circuits.nonRevocation, setting.T)
		test.PanicIfErr(err)

		family := fmt.Sprintf("baseline-%s-D%d-E%g-T%d-K%d-deltaL%d%s", setting.Service, setting.D, setting.E, setting.T, setting.K, setting.NymCount, suffix)
		if ub, ok := b.(*usefulbench.UsefulBenchmaker); ok {
			ub.Result[family+"-env"] = map[string]any{
				"E":      setting.E,
				"T":      int64(setting.T),
				"K":      int64(setting.K),
				"deltaL": int64(setting.NymCount),
			}
		}

		benchmarkSync(&params, b, family, rl, circuits, nonRevocationParams, newCircuit, client, server)

		baselineFamily := fmt.Sprintf("baseline-%s-D%d-E%g-T%d-K%d%s", setting.Service, setting.D, setting.E, setting.T, setting.K, suffix)
		if OnlySync || seenBaseline[baselineFamily] {
			continue
		}
		verifyFamily := fmt.Sprintf("baseline-%s-D%d-E%g-T%d%s", setting.Service, setting.D, setting.E, setting.T, suffix)
		benchmarkBaseline(&params, b, baselineFamily, verifyFamily, !seenVerify[verifyFamily], rl, circuits, nonRevocationParams, client, server)
		seenBaseline[baselineFamily] = true
		seenVerify[verifyFamily] = true
	}
}

func benchmarkFixed(params *test.TestParams, b usefulbench.Benchmarker, family string, client, server bool) (*snark.SnarkParams, *snark.SnarkParams) {
	joinCircuit, err := snark.InitSNARK(&circuit.JoinRequestCircuit{})
	test.PanicIfErr(err)
	signCircuit, err := snark.InitSNARK(&precomputes.AuthCircuit{})
	test.PanicIfErr(err)
	updateCircuit, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	test.PanicIfErr(err)
	dump.DumpUnsafeKeys(family, "sign", signCircuit)
	dump.DumpUnsafeKeys(family, "update", updateCircuit)

	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	if client {
		b.Run(family+"--request-join", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, _, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
				test.PanicIfErr(err)
			}
		})
	}

	if server {
		joinReq, _, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
		test.PanicIfErr(err)

		b.Run(family+"--verify-joinreq", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				err := joinReq.Verify(params.Period, joinCircuit.VerifyKey)
				test.PanicIfErr(err)
			}
		})

		b.Run(family+"--issue-credential", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := params.GSK.IssueCredential(params.UPK)
				test.PanicIfErr(err)
			}
		})
	}

	for _, protocol := range []string{"sign", "update"} {
		operation := protocol
		if protocol == "sign" {
			operation = "auth"
		}
		if client {
			b.Run(family+"--"+operation+"-load-prove", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					_, err := load.LoadUserKey(family, protocol)
					test.PanicIfErr(err)
				}
			})
		}
		if server && !SkipVerify {
			b.Run(family+"--"+operation+"-load-verify", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					_, err := load.LoadGroupManagerKey(family, protocol)
					test.PanicIfErr(err)
				}
			})
		}
	}
	return signCircuit, updateCircuit
}

func benchmarkRL(params *test.TestParams, b usefulbench.Benchmarker, family string, nymCount int, server bool) witness.RevocationList {
	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	unsignedRL := test.EmptyRevocationList()
	nyms := test.EmptyRevokedNyms(nymCount)
	if server && !OnlySync {
		b.Run(family+"--generate-rl", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := params.GSK.GenerateRL(unsignedRL, nyms, 1)
				test.PanicIfErr(err)
			}
		})
	}
	rl, err := params.GSK.GenerateRL(unsignedRL, nyms, 1)
	test.PanicIfErr(err)
	return rl
}

func benchmarkBaseline(params *test.TestParams, b usefulbench.Benchmarker, family, verifyFamily string, measureVerify bool, rl witness.RevocationList, circuits *baselineCircuits, nonRevocationParams *snark.NonRevocationParams, client, server bool) {
	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	signCircuit, updateCircuit := circuits.sign, circuits.update
	authRL := witness.RevocationList{Entries: slices.Concat(rl.Entries, rl.Entries)}
	authNonRevocationParams, err := snark.NewNonRevocationParams(circuits.nonRevocation, len(authRL.Entries))
	test.PanicIfErr(err)
	authNonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, authRL, authNonRevocationParams)
	test.PanicIfErr(err)
	nonRevocationProofs := authNonRevocationProofs[:len(rl.Entries)]

	// Auth
	signer := params.Signer()
	if client {
		b.Run(family+"--auth-prove", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := zkban.Sign(params.M, params.CNT, signer, authRL, params.GPK, signCircuit.Prover(), authNonRevocationProofs, authNonRevocationParams.VerifyKey)
				test.PanicIfErr(err)
			}
		})
	}

	if server && !SkipVerify {
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, authNonRevocationParams.VerifyKey)
		test.PanicIfErr(err)

		b.Run(family+"--auth-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := vk.PrecomputeVerify(params.Period, authRL, params.GPK)
				test.PanicIfErr(err)
			}
		})

		if measureVerify {
			signature, err := zkban.Sign(params.M, params.CNT, signer, authRL, params.GPK, signCircuit.Prover(), authNonRevocationProofs, authNonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
			prepared, err := vk.PrecomputeVerify(params.Period, authRL, params.GPK)
			test.PanicIfErr(err)
			b.Run(verifyFamily+"--auth-verify", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					test.PanicIfErr(vk.VerifyPrepared(*prepared, params.M, signature))
				}
			})
		}
	}

	// Update
	if client {
		b.Run(family+"--update-prove", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := zkban.RequestUpdate(params.NextPeriod, signer, rl, params.GPK, updateCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
				test.PanicIfErr(err)
			}
		})
	}

	if server && !SkipVerify {
		vk, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationParams.VerifyKey)
		test.PanicIfErr(err)

		b.Run(family+"--update-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
				test.PanicIfErr(err)
			}
		})

		if measureVerify {
			request, err := zkban.RequestUpdate(params.NextPeriod, signer, rl, params.GPK, updateCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
			prepared, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
			test.PanicIfErr(err)
			b.Run(verifyFamily+"--update-verify", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					test.PanicIfErr(vk.VerifyPrepared(*prepared, request))
				}
			})
		}
	}
}

func benchmarkSync(params *test.TestParams, b usefulbench.Benchmarker, family string, rl witness.RevocationList, circuits *baselineCircuits, prover *snark.NonRevocationParams, measureLoad, client, server bool) {
	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	if measureLoad {
		if client {
			b.Run(family+"--sync-load-prove", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					_, err := load.LoadUserKey(circuits.name, "non-revocation")
					test.PanicIfErr(err)
				}
			})
		}
		if server && !SkipVerify {
			b.Run(family+"--sync-load-verify", func(b usefulbench.Benchmarker) {
				for b.Loop() {
					_, err := load.LoadGroupManagerKey(circuits.name, "non-revocation")
					test.PanicIfErr(err)
				}
			})
		}
	}

	if client {
		b.Run(family+"--sync-prove", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := zkban.ProveNonRevocations(params.USK, rl, prover)
				test.PanicIfErr(err)
			}
		})
	}
}
