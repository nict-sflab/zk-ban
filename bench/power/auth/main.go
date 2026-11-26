package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	"golang.org/x/sys/unix"
)

func main() {
	service := flag.String("service", "twitch", "service name")
	d := flag.Int("d", 1, "revocation duration")
	e := flag.Float64("e", 6.51, "E value")
	periods := flag.Int("periods", 0, "periods per revocation list; 0 uses all T periods")
	iterations := flag.Int("iterations", 5, "operations per measurement")
	flag.Parse()

	bench.KList = []int{5}
	settings, err := bench.Settings()
	test.PanicIfErr(err)
	var selected bench.Setting
	for _, setting := range settings {
		if setting.Service == *service && setting.E == *e && setting.D == *d && setting.K == 5 {
			selected = setting
			break
		}
	}
	if selected.T == 0 || *periods < 0 || *periods > selected.T || *iterations < 1 {
		panic("invalid auth setting or period count")
	}
	core.MaxPeriod, core.MaxSession = selected.T, selected.K
	params := test.PrepareParams()
	rl, err := params.GSK.GenerateRL(test.EmptyRevocationList(), test.EmptyRevokedNyms(selected.NymCount), 1)
	test.PanicIfErr(err)
	authRL := test.EmptyRevocationList()
	for i := range authRL.Entries {
		authRL.Entries[i].Period.SetInt64(rl.Entries[len(rl.Entries)-1].Period.Int64() + int64(i) + 1)
	}
	authRL, err = params.GSK.GenerateRL(authRL, test.EmptyRevokedNyms(selected.NymCount), 1)
	test.PanicIfErr(err)
	if *periods > 0 {
		rl.Entries = rl.Entries[:*periods]
		authRL.Entries = authRL.Entries[:*periods]
	}
	measuredNyms := 2 * (len(rl.Entries)*(selected.NymCount/selected.T) + min(len(rl.Entries), selected.NymCount%selected.T))
	authRL.Entries = slices.Concat(rl.Entries, authRL.Entries)
	fmt.Printf("zk-BAN auth: service=%s D=%d E=%g T=%d K=%d deltaL=%d measured_periods=%d measured_nyms=%d gomaxprocs=%d iterations=%d warmups=1\n",
		selected.Service, selected.D, selected.E, selected.T, selected.K, selected.NymCount, len(authRL.Entries), measuredNyms, runtime.GOMAXPROCS(0), *iterations)
	syncCircuit, err := snark.InitSNARK(circuit.NewSyncCircuit(params.GPK))
	test.PanicIfErr(err)
	syncParams, err := snark.NewSyncParams(syncCircuit)
	test.PanicIfErr(err)
	syncProofs, err := zkban.SyncProves(params.USK, authRL, syncParams)
	test.PanicIfErr(err)
	signCircuit, err := snark.InitSNARK(&precomputes.AuthCircuit{})
	test.PanicIfErr(err)
	prover := signCircuit.Prover()
	signer := params.Signer()
	fmt.Printf("constraints=%d phase=warmup\n", signCircuit.ConstraintSystem.GetNbConstraints())
	_, err = zkban.Sign(params.M, params.CNT, signer, params.GPK, prover, syncProofs, syncParams.VerifyKey)
	test.PanicIfErr(err)
	signatures := make([]*zkban.Signature, *iterations)
	runtime.GC()

	var start, end unix.Timespec
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &start))
	for i := range signatures {
		signatures[i], err = zkban.Sign(params.M, params.CNT, signer, params.GPK, prover, syncProofs, syncParams.VerifyKey)
		test.PanicIfErr(err)
	}
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &end))
	fmt.Printf("pid=%d clock=CLOCK_BOOTTIME start_ns=%d end_ns=%d iterations=%d\n", os.Getpid(), start.Nano(), end.Nano(), *iterations)
	for _, signature := range signatures {
		test.PanicIfErr(signature.Verify(params.M, params.Period, authRL, params.GPK, signCircuit.VerifyKey, syncParams.VerifyKey))
	}
	fmt.Printf("verified_signatures=%d phase=done\n", len(signatures))
}
