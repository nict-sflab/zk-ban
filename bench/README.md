# Benchmark

### How to work

```sh
# Latency
go test ./latency -run '^$' -bench '^BenchmarkBaselineClientRun$' -benchtime 5x -timeout 0 | tee client.log

go test ./latency -run '^$' -bench '^BenchmarkBaselineServerRun$' -benchtime 5x -timeout 0 | tee server.log

go test ./throuput -run '^$' -bench  -benchtime 5x -timeout 0 

# Storage 

go run ./storage/baseline
```
