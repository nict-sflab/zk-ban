package latency

import (
	"testing"

	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
)

func BenchmarkCaseStudyRun(b *testing.B) {
	BenchmarkCaseStudy(&usefulbench.StandardBenchMarker{B: b})
}
