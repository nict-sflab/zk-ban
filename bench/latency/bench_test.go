package latency

import (
	"testing"

	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
)

func BenchmarkBaselineRun(b *testing.B) {
	BenchmarkBaseline(&usefulbench.StandardBenchMarker{B: b})

}
