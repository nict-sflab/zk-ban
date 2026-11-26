package storage

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/test"
)

func BenchSync(root, itemName string, result Result) {
	params := test.PrepareParams()
	syncCircuit, err := snark.InitSNARK(circuit.NewSyncCircuit(params.GPK))
	test.PanicIfErr(err)

	for kind, writer := range map[string]io.WriterTo{
		"cs": syncCircuit.ConstraintSystem,
		"pk": syncCircuit.ProveKey,
		"vk": syncCircuit.VerifyKey,
	} {
		StoreWritableSize(itemName, kind, root, writer, result)
	}

	j, err := json.Marshal(result)
	test.PanicIfErr(err)
	fmt.Printf("result %s\n", j)
}
