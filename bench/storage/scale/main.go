package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"

	"github.com/akakou/zk-ban/bench/storage"
	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/test"
)

func main() {
	result := make(storage.Result)
	basePeriods, baseSessions := core.MaxPeriod, core.MaxSession
	defer func() {
		core.MaxPeriod, core.MaxSession = basePeriods, baseSessions
	}()

	for _, periods := range []int{15, 30, 60} {
		for sessions := 5; sessions <= 50; sessions += 5 {
			runtime.GC()
			core.MaxPeriod, core.MaxSession = periods, sessions
			name := fmt.Sprintf("%d-%d", periods, sessions)
			storage.BenchNonRevocation("non-revocation", name, name, result)
		}
	}

	encoded, err := json.Marshal(result)
	test.PanicIfErr(err)
	fmt.Printf("%s", encoded)
	test.PanicIfErr(os.WriteFile("update-storage.json", encoded, 0o644))
}
