package throuput

import (
	"runtime"
	"testing"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/test"
)

func BenchmarkHandleParallel(b *testing.B) {
	b.Logf("GOMAXPROCS=%d", runtime.GOMAXPROCS(0))
	rl := test.EmptyUniformRevocationList(30, 30000)
	params := test.PrepareParams()
	_, signCircuit, _, nonRevocationCircuit := test.PrepareCircuit(rl, params.GPK)

	rlSize := rl.Sizes()
	nyms := test.EmptyRevokedNyms(rlSize)
	rl, err := params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)

	signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationCircuit.Prover())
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
	b.Logf("GOMAXPROCS=%d", runtime.GOMAXPROCS(0))
	params := test.PrepareParams()

	name := "throuput"
	cacheName := "baseline-" + name
	rl := test.EmptyUniformRevocationList(30, 30000)
	prover, nonRevocationProver, verifier := test.PrepareUpdateKeyCached(rl.Sizes(), cacheName, params.GPK)

	rlSize := rl.Sizes()
	nyms := test.EmptyRevokedNyms(rlSize)
	rl, err := params.GSK.GenerateRL(rl, nyms, 1)
	test.PanicIfErr(err)

	updateRequest, _ := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, prover, nonRevocationProver)
	vk, err := precomputes.NewUpdateVerificationKeyBLS12381(*verifier.VerifyKey, *verifier.NonRevocationVerifyKey)
	test.PanicIfErr(err)

	prepared, _ := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err = vk.VerifyPrepared(*prepared, updateRequest, params.NextPeriod, params.Period)
			test.PanicIfErr(err)

			_, err = params.GSK.IssueCredential(params.UPK)
			test.PanicIfErr(err)
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}
