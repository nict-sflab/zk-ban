package throuput

import (
	"runtime"
	"testing"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/test"
)

func BenchmarkHandleParallel(b *testing.B) {
	basePeriod := core.MaxPeriod
	core.MaxPeriod = bench.BasePeriod
	defer func() { core.MaxPeriod = basePeriod }()

	b.Logf("GOMAXPROCS=%d", runtime.GOMAXPROCS(1))
	rl := test.EmptyRevocationList()
	params := test.PrepareParams()
	_, signCircuit, _, nonRevocationCircuit := test.PrepareCircuit(rl, params.GPK)

	nyms := test.EmptyRevokedNyms(bench.BaseSubRevocation)
	rl, err := params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)

	nonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, rl, nonRevocationCircuit)
	test.PanicIfErr(err)
	signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationProofs, nonRevocationCircuit.VerifyKey)
	test.PanicIfErr(err)

	vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
	test.PanicIfErr(err)

	prepared, err := vk.PrecomputeVerify(params.Period, rl, params.GPK)
	test.PanicIfErr(err)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err = vk.VerifyPrepared(*prepared, params.M, signature)
			test.PanicIfErr(err)
		}
	})
	b.StopTimer()

	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}

func BenchmarkHandleParallel2(b *testing.B) {
	basePeriod := core.MaxPeriod
	core.MaxPeriod = bench.BasePeriod
	defer func() { core.MaxPeriod = basePeriod }()

	b.Logf("GOMAXPROCS=%d", runtime.GOMAXPROCS(0))
	params := test.PrepareParams()

	name := "throuput"
	cacheName := "baseline-" + name
	rl := test.EmptyRevocationList()
	prover, nonRevocationProver, verifier := test.PrepareUpdateKeyCached(cacheName, params.GPK)

	nyms := test.EmptyRevokedNyms(bench.BaseSubRevocation)
	rl, err := params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)

	nonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, rl, nonRevocationProver)
	test.PanicIfErr(err)
	updateRequest, _ := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, prover, nonRevocationProofs, verifier.NonRevocationKey)
	vk, err := precomputes.NewUpdateVerificationKeyBLS12381(*verifier.VerifyKey, verifier.NonRevocationKey)
	test.PanicIfErr(err)

	prepared, _ := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err = vk.VerifyPrepared(*prepared, updateRequest)
			test.PanicIfErr(err)

			_, err = params.GSK.IssueCredential(params.UPK)
			test.PanicIfErr(err)
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}
