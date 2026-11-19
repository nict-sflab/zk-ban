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
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	"github.com/consensys/gnark/backend/groth16"
	"golang.org/x/sys/unix"
)

func main() {
	d := flag.Int("d", 1, "Twitch revocation duration")
	e := flag.Float64("e", 16.2, "Twitch E value")
	periods := flag.Int("periods", 0, "measured periods; 0 uses all T periods")
	flag.Parse()

	settings, err := bench.Settings()
	test.PanicIfErr(err)
	var selected bench.Setting
	for _, setting := range settings {
		if setting.Service == "twitch" && setting.E == *e && setting.D == *d && setting.K == 5 {
			selected = setting
			break
		}
	}
	if selected.T == 0 || *periods < 0 || *periods > selected.T {
		panic("invalid sync setting or period count")
	}
	core.MaxPeriod, core.MaxSession = selected.T, selected.K
	params := test.PrepareParams()
	rl, err := params.GSK.GenerateRL(test.EmptyRevocationList(), test.EmptyRevokedNyms(selected.NymCount), 1)
	test.PanicIfErr(err)
	if *periods > 0 {
		rl.Entries = rl.Entries[:*periods]
	}
	measuredNyms := len(rl.Entries)*(selected.NymCount/selected.T) + min(len(rl.Entries), selected.NymCount%selected.T)
	fmt.Printf("zk-BAN sync: service=twitch D=%d E=%g T=%d K=%d deltaL=%d measured_periods=%d measured_nyms=%d workers=%d gomaxprocs=%d iterations=1 warmups=1\n",
		selected.D, selected.E, selected.T, selected.K, selected.NymCount, len(rl.Entries), measuredNyms,
		min(len(rl.Entries), min(8, max(1, runtime.GOMAXPROCS(0)/2))), runtime.GOMAXPROCS(0))
	base, err := snark.InitSNARK(circuit.NewNonRevocationCircuit(params.GPK))
	test.PanicIfErr(err)
	prover, err := snark.NewNonRevocationParams(base, selected.T)
	test.PanicIfErr(err)
	fmt.Printf("constraints=%d phase=warmup\n", base.ConstraintSystem.GetNbConstraints())
	_, err = zkban.ProveNonRevocations(params.USK, rl, prover)
	test.PanicIfErr(err)
	runtime.GC()

	var start, end unix.Timespec
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &start))
	proofs, err := zkban.ProveNonRevocations(params.USK, rl, prover)
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &end))
	test.PanicIfErr(err)
	fmt.Printf("pid=%d clock=CLOCK_BOOTTIME start_ns=%d end_ns=%d iterations=1\n", os.Getpid(), start.Nano(), end.Nano())

	for i, proof := range proofs {
		wit, err := circuit.NewNonRevocationWitness(params.USK, rl.Entries[i])
		test.PanicIfErr(err)
		public, err := wit.Public()
		test.PanicIfErr(err)
		test.PanicIfErr(groth16.Verify(proof, prover.VerifyKey.Groth16, public))
	}
	fmt.Printf("verified_proofs=%d phase=done\n", len(proofs))
}
