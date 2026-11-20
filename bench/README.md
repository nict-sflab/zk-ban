# Benchmark

### How to work

```sh
# Latency
# using https://github.com/akakou/sync-run
sync-run "go test ./latency -run '^$' -bench '^BenchmarkBaselineClientRun$' -benchtime 5x -timeout 0 | tee client.log"

# with out sync-run
# go test ./latency -run '^$' -bench '^BenchmarkBaselineClientRun$' -benchtime 5x -timeout 0 | tee client.log

go test ./latency -run '^$' -bench '^BenchmarkBaselineServerRun$' -benchtime 5x -timeout 0 | tee server.log

cd ./throuput && go test -bench ./ -benchtime 5x -timeout 0 | tee throughput.log

# Storage 

go run ./storage/baseline
```
