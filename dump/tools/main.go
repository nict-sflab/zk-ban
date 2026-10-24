package main

import (
	"flag"
	"log"
	"os"

	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/witness"
)

func main() {
	keyPath := flag.String("gpk", "", "path to the serialized group public key")
	flag.Parse()
	key, err := os.ReadFile(*keyPath)
	if err != nil {
		log.Fatalf("read group public key (-gpk): %v", err)
	}
	gpk, err := witness.GroupPublicKeyFromBytes(key)
	if err != nil {
		log.Fatalf("parse group public key: %v", err)
	}
	dump.KeyPath = "../../../zk-ban-system/keys/"

	rl := witness.MakeGaussianRLSize(12, 12, 4)
	dump.DumpBasicKeys(rl, gpk, dump.DumpUnsafeKeys)
	// dump.DumpUpdateKeys(260, 540)
	// dump.DumpUpdateKeys(260, 270)
	// dump.DumpUpdateKeys(130, 540)
	// dump.DumpUpdateKeys(130, 270)
	// dump.DumpdumpUpdateKeys(75, 270)
	// dump.DumpUpdateKeys(130, 135)
	// dump.DumpUpdateKeys(75, 135)
	// dump.DumpUpdateKeys(32, 135)
	dump.DumpUpdateKeys("gausse", rl, gpk, dump.DumpUnsafeKeys)
}
