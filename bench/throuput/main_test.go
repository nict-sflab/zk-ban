package throuput

import (
	"fmt"
	"runtime"
	"slices"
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
	_, signCircuit, updateCircuit, syncCircuit := test.PrepareCircuit(test.EmptyRevocationList(), params.GPK)

	for _, setting := range settings {
		if setting.Service != "twitch" || (setting.D != 30 && setting.D != 90) || setting.E != 6.51 || setting.K != core.MaxSession {
			continue
		}
		name := fmt.Sprintf("%s-D%d-E%g-T%d-K%d-deltaL%d", setting.Service, setting.D, setting.E, setting.T, setting.K, setting.NymCount)
		b.Run(name, func(b *testing.B) {
			core.MaxPeriod = setting.T
			rl := test.EmptyRevocationList()
			nyms := test.EmptyRevokedNyms(setting.NymCount)
			rl, err := params.GSK.GenerateRL(rl, nyms, 1)
			test.PanicIfErr(err)

			authRL := test.EmptyRevocationList()
			for i := range authRL.Entries {
				authRL.Entries[i].Period.SetInt64(rl.Entries[len(rl.Entries)-1].Period.Int64() + int64(i) + 1)
			}
			authRL, err = params.GSK.GenerateRL(authRL, test.EmptyRevokedNyms(setting.NymCount), 1)
			test.PanicIfErr(err)
			authRL.Entries = slices.Concat(rl.Entries, authRL.Entries)

			syncParams, err := snark.NewSyncParams(syncCircuit.SnarkParams)
			test.PanicIfErr(err)
			authSyncProofs, err := zkban.SyncProves(params.USK, authRL, syncParams)
			test.PanicIfErr(err)
			syncProofs := authSyncProofs[:len(rl.Entries)]
			signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), params.GPK, signCircuit.Prover(), authSyncProofs, syncParams.VerifyKey)
			test.PanicIfErr(err)

			authVK, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, syncParams.VerifyKey)
			test.PanicIfErr(err)

			authPrepared, err := authVK.PrecomputeVerify(params.Period, authRL, params.GPK)
			test.PanicIfErr(err)

			request, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), params.GPK, updateCircuit.Prover(), syncProofs, syncParams.VerifyKey)
			test.PanicIfErr(err)
			updateVK, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, syncParams.VerifyKey)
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
				b.ReportMetric(float64(len(rl.Entries)), "periods")
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})

			b.Run("Auth", func(b *testing.B) {
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						test.PanicIfErr(authVK.VerifyPrepared(*authPrepared, params.M, signature))
					}
				})
				b.StopTimer()
				b.ReportMetric(float64(len(authRL.Entries)), "periods")
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})
		})
	}
}
