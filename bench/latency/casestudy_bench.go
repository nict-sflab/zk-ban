package latency

import (
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
	zkbantest "github.com/akakou/zk-ban/test"
	zkbanwitness "github.com/akakou/zk-ban/witness"
)

// BenchmarkCaseStudy measures RequestUpdate proof generation latency,
// including the non-revocation check. Key generation and loading are
// performed outside the benchmarked section.
func BenchmarkCaseStudy(b usefulbench.Benchmarker) {
	rlSize := zkbanwitness.RevocationListSize{
		3697, 113, 99, 68, 48, 6, 4, 2, 2,
		1, 1, 1, 1, 1, 1, 1, 1, 1,
	}

	params := zkbantest.PrepareParams()
	rl := zkbanwitness.EmptyRevocationList(rlSize)
	benchmarkNonRevocation(&params, rl, b, "case-study", "-"+Name)
}
