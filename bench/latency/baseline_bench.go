package latency

import (
	"fmt"
	"runtime"

	gnarkprecomputes "github.com/akakou/gnark-precomputes"
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

var BaseSubRevocation = 32768
var BasePeriods = 30

var Name = ""

func BenchmarkBaseline(b usefulbench.Benchmarker) {
	params := test.PrepareParams()

	ub, ok := b.(*usefulbench.UsefulBenchmaker)

	if ok {
		ub.Result["env"]["basePeriodNum"] = int64(BasePeriods)
		ub.Result["env"]["baseNymNum"] = int64(BaseSubRevocation)
	}

	if !OnlyNonRevocation {
		benchmarkBaseline(&params, b)
	}

	rlU := test.EmptyUniformRevocationList(BasePeriods, BaseSubRevocation)
	benchmarkNonRevocation(&params, rlU, b, "baseline", "-"+Name+"uniform")

	if OnlyUniform {
		return
	}

	rlP := test.EmptyProportionalRevocationList(BasePeriods, BaseSubRevocation)
	benchmarkNonRevocation(&params, rlP, b, "baseline", "-"+Name+"proportional")

	rlG := test.EmptyGaussianRevocationList(BasePeriods, BaseSubRevocation)
	benchmarkNonRevocation(&params, rlG, b, "baseline", "-"+Name+"gaussian")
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
			r := primitives.RandBigInt()
			commit, err := signer.CommitSign(params.M, r, params.CNT)
			test.PanicIfErr(err)
			wit, err := circuit.NewSignWitness(params.M, r, params.CNT, commit, signer, params.GPK)
			test.PanicIfErr(err)
			_, err = groth16.Prove(signCircuit.ConstraintSystem, signCircuit.ProveKey, wit)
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

		r := primitives.RandBigInt()
		commit, err := signer.CommitSign(params.M, r, params.CNT)
		test.PanicIfErr(err)
		wit, err := circuit.NewSignWitness(params.M, r, params.CNT, commit, signer, params.GPK)
		test.PanicIfErr(err)
		proof, err := groth16.Prove(signCircuit.ConstraintSystem, signCircuit.ProveKey, wit)
		test.PanicIfErr(err)
		vk, err := gnarkprecomputes.FromBLS12381GnarkKey(signCircuit.VerifyKey, &precomputes.AuthCircuit{})
		test.PanicIfErr(err)

		b.Run("baseline--auth-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				wit, err := circuit.NewPublicSignWitness(params.M, 0, commit, params.Period, params.GPK)
				test.PanicIfErr(err)
				_, err = vk.PreparePublicInputs(wit)
				test.PanicIfErr(err)
			}
		})

		pubWit, err := wit.Public()
		test.PanicIfErr(err)
		prepared, err := vk.PreparePublicInputs(pubWit)
		test.PanicIfErr(err)
		b.Run("baseline--auth-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				wit, err := circuit.NewPublicSignWitness(params.M, 0, commit, params.Period, params.GPK)
				test.PanicIfErr(err)
				test.PanicIfErr(vk.VerifyPrepared(proof, wit, prepared))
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
			ticket, err := params.USK.OneTimeTicket(params.Period)
			test.PanicIfErr(err)
			publicKey, err := params.USK.PublicKey(params.NextPeriod)
			test.PanicIfErr(err)
			wit, err := circuit.NewUpdateCircuitWitness(params.NextPeriod, publicKey, ticket, params.Signer(), params.GPK)
			test.PanicIfErr(err)
			_, err = groth16.Prove(updateCircuit.ConstraintSystem, updateCircuit.ProveKey, wit)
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

		ticket, err := params.USK.OneTimeTicket(params.Period)
		test.PanicIfErr(err)
		publicKey, err := params.USK.PublicKey(params.NextPeriod)
		test.PanicIfErr(err)
		wit, err := circuit.NewUpdateCircuitWitness(params.NextPeriod, publicKey, ticket, params.Signer(), params.GPK)
		test.PanicIfErr(err)
		proof, err := groth16.Prove(updateCircuit.ConstraintSystem, updateCircuit.ProveKey, wit)
		test.PanicIfErr(err)
		vk, err := gnarkprecomputes.FromBLS12381GnarkKey(updateCircuit.VerifyKey, &precomputes.UpdateCircuit{})
		test.PanicIfErr(err)

		b.Run("baseline--update-precomputes", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				wit, err := circuit.NewPublicUpdateCircuitWitness(params.NextPeriod, publicKey, ticket, params.Period, params.GPK)
				test.PanicIfErr(err)
				_, err = vk.PreparePublicInputs(wit)
				test.PanicIfErr(err)
			}
		})

		pubWit, err := wit.Public()
		test.PanicIfErr(err)
		prepared, err := vk.PreparePublicInputs(pubWit)
		test.PanicIfErr(err)
		b.Run("baseline--update-verify", func(b usefulbench.Benchmarker) {
			for b.Loop() {
				wit, err := circuit.NewPublicUpdateCircuitWitness(params.NextPeriod, publicKey, ticket, params.Period, params.GPK)
				test.PanicIfErr(err)
				test.PanicIfErr(vk.VerifyPrepared(proof, wit, prepared))
			}
		})
	}
}

func benchmarkNonRevocation(params *test.TestParams, rl zkbanw.RevocationList, b usefulbench.Benchmarker, family, suffix string) {
	rlSize := rl.Sizes()
	nyms := test.EmptyRevokedNyms(rlSize)
	var err error
	rl, err = params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)
	cacheName := fmt.Sprintf("%s%s-%d-%d-%d", family, suffix, len(rl.Entries), rl.Size(), circuit.MaxSession)
	_, prover, verifier := test.PrepareUpdateKeyCached(rl.Sizes(), cacheName, params.GPK)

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

	vk, err := gnarkprecomputes.FromBLS12381GnarkKey(
		*verifier.NonRevocationVerifyKey,
		&precomputes.NonRevocationCircuit{},
	)
	test.PanicIfErr(err)

	hashTag := int64(zkbanw.ONE_TIME_TICKET)
	ticket, err := params.USK.OneTimeTicket(params.Period)
	test.PanicIfErr(err)
	binding := ticket.Number

	b.Run(tag+"-prove"+suffix, func(b usefulbench.Benchmarker) {
		for b.Loop() {
			_, err := zkban.ProveNonRevocation(binding, hashTag, params.Signer(), rl, params.GPK, prover)
			test.PanicIfErr(err)
		}
	})

	if SkipVerify {
		return
	}

	proof, err := zkban.ProveNonRevocation(binding, hashTag, params.Signer(), rl, params.GPK, prover)
	test.PanicIfErr(err)

	b.Run(tag+"-precomputes"+suffix, func(b usefulbench.Benchmarker) {
		for b.Loop() {
			wit, err := circuit.NewPublicNonRevocationWitness(binding, rl, params.GPK)
			test.PanicIfErr(err)
			_, err = vk.PreparePublicInputs(wit)
			test.PanicIfErr(err)
		}
	})

	pubWit, err := circuit.NewPublicNonRevocationWitness(binding, rl, params.GPK)
	test.PanicIfErr(err)
	prepared, err := vk.PreparePublicInputs(pubWit)
	test.PanicIfErr(err)

	b.Run(tag+"-verify"+suffix, func(b usefulbench.Benchmarker) {
		for b.Loop() {
			// The revocation list has already been precomputed.
			wit, err := circuit.NewPublicNonRevocationWitness(binding, zkbanw.RevocationList{}, params.GPK)
			test.PanicIfErr(err)
			test.PanicIfErr(vk.VerifyPrepared(proof, wit, prepared))
		}
	})
}
