package latency

import (
	"testing"

	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
)

func BenchmarkBaselineRun(b *testing.B) {
	BenchmarkBaseline(&usefulbench.StandardBenchMarker{B: b})
}

func BenchmarkBaselineClientRun(b *testing.B) {
	BenchmarkBaselineClient(&usefulbench.StandardBenchMarker{B: b})
}

func BenchmarkBaselineServerRun(b *testing.B) {
	BenchmarkBaselineServer(&usefulbench.StandardBenchMarker{B: b})
}
