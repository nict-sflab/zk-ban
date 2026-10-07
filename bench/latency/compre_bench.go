package latency

import (
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
	"github.com/akakou/zk-ban/test"
)

func BenchmarkCompare(b usefulbench.Benchmarker) {
	params := test.PrepareParams()

	baseNym := 1024 * 32
	basePeriod := 30

	ub, ok := b.(*usefulbench.UsefulBenchmaker)

	if ok {
		ub.Result["env"]["basePeriodNum"] = int64(basePeriod)
		ub.Result["env"]["baseNymNum"] = int64(baseNym)
	}

	benchmarkBaseline(&params, b)
	benchmarkBasicUpdate(&params, b)
	rlU := test.EmptyUniformRevocationList(basePeriod, baseNym)
	benchmarkNonRevocation(&params, rlU, b, "baseline", "-compare-uniform")
	if OnlyUniform {
		return
	}
	rlP := test.EmptyProportionalRevocationList(basePeriod, baseNym)
	benchmarkNonRevocation(&params, rlP, b, "baseline", "-compare-proportional")
	rlG := test.EmptyGaussianRevocationList(basePeriod, baseNym)
	benchmarkNonRevocation(&params, rlG, b, "baseline", "-compare-gaussian")
}
