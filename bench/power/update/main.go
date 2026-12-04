package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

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
	periods := flag.Int("periods", 0, "measured periods; 0 uses all T periods")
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
		panic("invalid update setting or period count")
	}
	core.MaxPeriod, core.MaxSession = selected.T, selected.K
	params := test.PrepareParams()
	rl, err := params.GSK.GenerateRL(test.EmptyRevocationList(), test.EmptyRevokedNyms(selected.NymCount), 1)
	test.PanicIfErr(err)
	if *periods > 0 {
		rl.Entries = rl.Entries[:*periods]
	}
	measuredNyms := len(rl.Entries)*(selected.NymCount/selected.T) + min(len(rl.Entries), selected.NymCount%selected.T)
	fmt.Printf("zk-BAN update: service=%s D=%d E=%g T=%d K=%d deltaL=%d measured_periods=%d measured_nyms=%d gomaxprocs=%d iterations=%d warmups=1\n",
		selected.Service, selected.D, selected.E, selected.T, selected.K, selected.NymCount, len(rl.Entries), measuredNyms, runtime.GOMAXPROCS(0), *iterations)
	syncCircuit, err := snark.InitSNARK(circuit.NewSyncCircuit(params.GPK))
	test.PanicIfErr(err)
	syncParams, err := snark.NewSyncParams(syncCircuit)
	test.PanicIfErr(err)
	syncProofs, err := zkban.SyncProves(params.USK, rl, syncParams)
	test.PanicIfErr(err)
	updateCircuit, err := snark.InitSNARK(&precomputes.UpdateCircuit{})
	test.PanicIfErr(err)
	prover := updateCircuit.Prover()
	signer := params.Signer()
	fmt.Printf("constraints=%d phase=warmup\n", updateCircuit.ConstraintSystem.GetNbConstraints())
	_, err = zkban.RequestUpdate(params.NextPeriod, signer, params.GPK, prover, syncProofs, syncParams.VerifyKey)
	test.PanicIfErr(err)
	requests := make([]*zkban.UpdateRequest, *iterations)
	runtime.GC()

	var start, end unix.Timespec
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &start))
	for i := range requests {
		requests[i], err = zkban.RequestUpdate(params.NextPeriod, signer, params.GPK, prover, syncProofs, syncParams.VerifyKey)
		test.PanicIfErr(err)
	}
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &end))
	fmt.Printf("pid=%d clock=CLOCK_BOOTTIME start_ns=%d end_ns=%d iterations=%d\n", os.Getpid(), start.Nano(), end.Nano(), *iterations)

	for _, request := range requests {
		test.PanicIfErr(request.Verify(params.NextPeriod, params.Period, rl, params.GPK, updateCircuit.VerifyKey, syncParams.VerifyKey))
	}
	fmt.Printf("verified_requests=%d phase=done\n", len(requests))
}
