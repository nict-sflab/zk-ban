package latency

import (
	"runtime"

	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/test"
)

func BenchmarkScalability(b usefulbench.Benchmarker) {
	basePeriod, baseSession := core.MaxPeriod, core.MaxSession
	defer func() {
		core.MaxPeriod, core.MaxSession = basePeriod, baseSession
	}()
	core.MaxPeriod = bench.BasePeriod

	if ub, ok := b.(*usefulbench.UsefulBenchmaker); ok {
		ub.Result["env"]["basePeriodNum"] = int64(core.MaxPeriod)
		ub.Result["env"]["baseNymNum"] = int64(BaseSubRevocation)
	}

	for session := 5; session <= 50; session += 5 {
		runtime.GC()
		core.MaxSession = session

		params := test.PrepareParams()
		rl := test.EmptyRevocationList()
		benchmarkNonRevocation(&params, rl, b, "sess-increase", "")
	}
}
