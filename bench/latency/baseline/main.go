package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/akakou/zk-ban/bench/latency"
	"github.com/akakou/zk-ban/bench/latency/utils/usefulbench"
)

const COUNT = 20

func main() {
	side := flag.String("side", "all", "benchmark side: all, client, server")
	flag.Parse()
	bb := usefulbench.New(COUNT)
	filename := "baseline-bench.json"
	switch *side {
	case "all":
		latency.BenchmarkBaseline(bb)
	case "client":
		latency.BenchmarkBaselineClient(bb)
		filename = "baseline-client-bench.json"
	case "server":
		latency.BenchmarkBaselineServer(bb)
		filename = "baseline-server-bench.json"
	default:
		log.Fatalf("invalid side %q: choose all, client, or server", *side)
	}

	bb.SaveJson(filename)
	fmt.Printf("%v\n", bb.ResultJson())
}
