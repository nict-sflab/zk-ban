package storage

import (
	"io"

	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
	gnarkio "github.com/consensys/gnark/io"
)

type Result = map[string]map[string]map[string]int

func StoreSize(name, parent, root string, size int, result Result) {
	if _, ok := result[root]; !ok {
		result[root] = make(map[string]map[string]int)
	}
	if _, ok := result[root][parent]; !ok {
		result[root][parent] = make(map[string]int)
	}

	result[root][parent][name] = size
}
func StoreBufSize(name, parent, root string, buf []byte, result Result) {
	StoreSize(name, parent, root, len(buf), result)
}

func StoreWritableSize(name, parent, root string, writer io.WriterTo, result Result) {
	size, err := writer.WriteTo(io.Discard)
	test.PanicIfErr(err)

	StoreSize(name, parent, root, int(size), result)
}

func StoreRawWritableSize(name, parent, root string, writer gnarkio.WriterRawTo, result Result) {
	size, err := writer.WriteRawTo(io.Discard)
	test.PanicIfErr(err)

	StoreSize(name, parent, root, int(size), result)
}

func StoreCircuitObjectSize(parent, root string, p *snark.SnarkParams, result Result) {
	StoreWritableSize("cs", parent, root, p.ConstraintSystem, result)
	StoreWritableSize("pk", parent, root, p.ProveKey, result)
	StoreWritableSize("vk", parent, root, p.VerifyKey, result)
}
