package throuput

import (
	"fmt"
	"runtime"
	"testing"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
)

func BenchmarkServerThroughput(b *testing.B) {
	settings, err := bench.Settings()
	test.PanicIfErr(err)

	basePeriod := core.MaxPeriod
	defer func() { core.MaxPeriod = basePeriod }()

	b.Logf("GOMAXPROCS=%d", runtime.GOMAXPROCS(0))
	params := test.PrepareParams()
	_, signCircuit, updateCircuit, nonRevocationCircuit := test.PrepareCircuit(test.EmptyRevocationList(), params.GPK)

	for _, setting := range settings {
		if setting.Service != "twitch" || (setting.D != 30 && setting.D != 120) || setting.E != 16.2 || setting.K != core.MaxSession {
			continue
		}
		name := fmt.Sprintf("%s-D%d-E%g-T%d-K%d-deltaL%d", setting.Service, setting.D, setting.E, setting.T, setting.K, setting.NymCount)
		b.Run(name, func(b *testing.B) {
			core.MaxPeriod = setting.T
			rl := test.EmptyRevocationList()
			nyms := test.EmptyRevokedNyms(setting.NymCount)
			rl, err := params.GSK.GenerateRL(rl, nyms, 1)
			test.PanicIfErr(err)

			nonRevocationParams, err := snark.NewNonRevocationParams(nonRevocationCircuit.SnarkParams, setting.T)
			test.PanicIfErr(err)
			nonRevocationProofs, err := zkban.ProveNonRevocations(params.USK, rl, nonRevocationParams)
			test.PanicIfErr(err)
			signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)

			authVK, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)

			authPrepared, err := authVK.PrecomputeVerify(params.Period, rl, params.GPK)
			test.PanicIfErr(err)

			request, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationProofs, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
			updateVK, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationParams.VerifyKey)
			test.PanicIfErr(err)
			updatePrepared, err := updateVK.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
			test.PanicIfErr(err)

			b.Run("Update", func(b *testing.B) {
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						test.PanicIfErr(updateVK.VerifyPrepared(*updatePrepared, request))
						_, err := params.GSK.IssueCredential(request.PublicKey)
						test.PanicIfErr(err)
					}
				})
				b.StopTimer()
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})

			b.Run("Auth", func(b *testing.B) {
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						test.PanicIfErr(authVK.VerifyPrepared(*authPrepared, params.M, signature))
					}
				})
				b.StopTimer()
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})
		})
	}
}
