package latency

import (
	"fmt"
	"runtime"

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
	zkbanw "github.com/akakou/zk-ban/witness"
)

var BaseSubRevocation = bench.BaseSubRevocation
var NoParallel = false
var SkipVerify = false
var OnlyNonRevocation = false
var Name = ""

func BenchmarkBaseline(b usefulbench.Benchmarker) {
	basePeriod := core.MaxPeriod
	core.MaxPeriod = bench.BasePeriod
	defer func() { core.MaxPeriod = basePeriod }()

	params := test.PrepareParams()

	ub, ok := b.(*usefulbench.UsefulBenchmaker)

	if ok {
		ub.Result["env"]["basePeriodNum"] = int64(core.MaxPeriod)
		ub.Result["env"]["baseSessionNum"] = int64(core.MaxSession)
		ub.Result["env"]["baseNymNum"] = int64(BaseSubRevocation)
	}

	if !OnlyNonRevocation {
		benchmarkBaseline(&params, b)
	}

	rl := test.EmptyRevocationList()
	benchmarkNonRevocation(&params, rl, b, "baseline", "-"+Name)

}

func benchmarkBaseline(params *test.TestParams, b usefulbench.Benchmarker) {
	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	// Join
	joinCircuit, err := snark.InitSNARK(&circuit.JoinRequestCircuit{})
	test.PanicIfErr(err)

	b.Run("baseline--request-join", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, _, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
			test.PanicIfErr(err)
		}
	})

	joinReq, _, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
	test.PanicIfErr(err)

	b.Run("baseline--verify-joinreq", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			err := joinReq.Verify(params.Period, joinCircuit.VerifyKey)
			test.PanicIfErr(err)
		}
	})

	b.Run("baseline--issue-credential", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			params.GSK.IssueCredential(params.UPK)
		}
	})

	unsignedRL := test.EmptyRevocationList()
	nyms := test.EmptyRevokedNyms(BaseSubRevocation)
	b.Run("baseline--generate-rl", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := params.GSK.GenerateRL(unsignedRL, nyms, 1)
			test.PanicIfErr(err)
		}
	})

	rl, err := params.GSK.GenerateRL(unsignedRL, nyms, 1)
	test.PanicIfErr(err)
	nonRevocationCircuit, err := snark.InitSNARK(circuit.NewNonRevocationCircuit(params.GPK))
	test.PanicIfErr(err)
	nonRevocationParams, err := snark.NewNonRevocationParams(nonRevocationCircuit, len(rl.Entries))
	test.PanicIfErr(err)
	nonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, rl, nonRevocationParams)
	test.PanicIfErr(err)
	if ub, ok := b.(*usefulbench.UsefulBenchmaker); ok {
		ub.Result["env"]["nonRevocationProofNum"] = int64(len(nonRevocationProofs))
	}

	// Auth
	signCircuit, err := snark.InitSNARK(&precomputes.AuthCircuit{})
	test.PanicIfErr(err)
	dump.KeyPath = test.TestKeyPath
	dump.DumpUnsafeKeys("baseline", "sign", signCircuit)

	b.Run("baseline--auth-load-prove", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := load.LoadUserKey("baseline", "sign")
			test.PanicIfErr(err)
		}
	})

	signer := params.Signer()
	b.Run("baseline--auth-prove", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := zkban.Sign(params.M, params.CNT, signer, rl, params.GPK, signCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
		}
	})

	if !SkipVerify {
		b.Run("baseline--auth-load-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := load.LoadGroupManagerKey("baseline", "sign")
				test.PanicIfErr(err)
			}
		})

		signature, err := zkban.Sign(params.M, params.CNT, signer, rl, params.GPK, signCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
		test.PanicIfErr(err)
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationParams.VerifyKey)
		test.PanicIfErr(err)

		b.Run("baseline--auth-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := vk.PrecomputeVerify(params.Period, rl, params.GPK)
				test.PanicIfErr(err)
			}
		})

		prepared, err := vk.PrecomputeVerify(params.Period, rl, params.GPK)
		test.PanicIfErr(err)
		b.Run("baseline--auth-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				test.PanicIfErr(vk.VerifyPrepared(*prepared, params.M, signature))
			}
		})
	}

	// Update
	updateCircuit, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	test.PanicIfErr(err)
	dump.KeyPath = test.TestKeyPath
	dump.DumpUnsafeKeys("baseline", "update", updateCircuit)

	b.Run("baseline--update-load-prove", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := load.LoadUserKey("baseline", "update")
			test.PanicIfErr(err)
		}
	})

	b.Run("baseline--update-prove", func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := zkban.RequestUpdate(params.NextPeriod, signer, rl, params.GPK, updateCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
		}
	})

	if !SkipVerify {
		b.Run("baseline--update-load-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := load.LoadGroupManagerKey("baseline", "update")
				test.PanicIfErr(err)
			}
		})

		request, err := zkban.RequestUpdate(params.NextPeriod, signer, rl, params.GPK, updateCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
		test.PanicIfErr(err)
		vk, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationParams.VerifyKey)
		test.PanicIfErr(err)

		b.Run("baseline--update-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
				test.PanicIfErr(err)
			}
		})

		prepared, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
		test.PanicIfErr(err)
		b.Run("baseline--update-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				test.PanicIfErr(vk.VerifyPrepared(*prepared, request))
			}
		})
	}
}

func benchmarkNonRevocation(params *test.TestParams, rl zkbanw.RevocationList, b usefulbench.Benchmarker, family, suffix string) {
	nyms := test.EmptyRevokedNyms(BaseSubRevocation)
	var err error
	rl, err = params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)
	cacheName := fmt.Sprintf("%s%s-%d-%d", family, suffix, core.MaxPeriod, core.MaxSession)
	_, prover, _ := test.PrepareUpdateKeyCached(cacheName, params.GPK)

	if NoParallel {
		previous := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(previous)
	}

	tag := family + "--non-revocation"
	b.Run(tag+"-load-prove"+suffix, func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := load.LoadUserKey(cacheName, "non-revocation")
			test.PanicIfErr(err)
		}
	})
	if !SkipVerify {
		b.Run(tag+"-load-verify"+suffix, func(b usefulbench.Benchmarker) {
			for b.Loop() {
				_, err := load.LoadGroupManagerKey(cacheName, "non-revocation")
				test.PanicIfErr(err)
			}
		})
	}

	b.Run(tag+"-prove"+suffix, func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := zkban.ProveNonRevocations(params.USK, rl, prover)
			test.PanicIfErr(err)
		}
	})

}
