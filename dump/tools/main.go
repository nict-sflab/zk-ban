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

	dump.DumpBasicKeys(dump.DumpUnsafeKeys)
	dump.DumpNonRevocationKeys("baseline", gpk, dump.DumpUnsafeKeys)
	dump.DumpMetadata("baseline")
}
