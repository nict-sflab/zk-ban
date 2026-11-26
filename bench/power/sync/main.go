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
	fmt.Printf("zk-BAN sync: service=%s D=%d E=%g T=%d K=%d deltaL=%d measured_periods=%d measured_nyms=%d workers=%d gomaxprocs=%d iterations=%d warmups=1\n",
		selected.Service, selected.D, selected.E, selected.T, selected.K, selected.NymCount, len(rl.Entries), measuredNyms,
		min(len(rl.Entries), min(8, max(1, runtime.GOMAXPROCS(0)/2))), runtime.GOMAXPROCS(0), *iterations)
	base, err := snark.InitSNARK(circuit.NewSyncCircuit(params.GPK))
	test.PanicIfErr(err)
	prover, err := snark.NewSyncParams(base)
	test.PanicIfErr(err)
	fmt.Printf("constraints=%d phase=warmup\n", base.ConstraintSystem.GetNbConstraints())
	_, err = zkban.SyncProves(params.USK, rl, prover)
	test.PanicIfErr(err)
	proofs := make([][]*zkban.SyncProof, *iterations)
	runtime.GC()

	var start, end unix.Timespec
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &start))
	for i := range proofs {
		proofs[i], err = zkban.SyncProves(params.USK, rl, prover)
		test.PanicIfErr(err)
	}
	test.PanicIfErr(unix.ClockGettime(unix.CLOCK_BOOTTIME, &end))
	fmt.Printf("pid=%d clock=CLOCK_BOOTTIME start_ns=%d end_ns=%d iterations=%d\n", os.Getpid(), start.Nano(), end.Nano(), *iterations)

	for _, batch := range proofs {
		for i, proof := range batch {
			wit, err := circuit.NewSyncWitness(params.USK, rl.Entries[i])
			test.PanicIfErr(err)
			public, err := wit.Public()
			test.PanicIfErr(err)
			test.PanicIfErr(groth16.Verify(proof.Proof, prover.VerifyKey.Groth16, public))
		}
	}
	fmt.Printf("verified_proofs=%d phase=done\n", len(proofs)*len(rl.Entries))
}
