#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")/.."
export GOTOOLCHAIN=local GOWORK=off
go version
for operation in sync auth update; do
    go build -mod=readonly -buildvcs=false -trimpath -o "power/$operation-power" "./power/$operation"
    go version -m "power/$operation-power"
    sha256sum "power/$operation-power"
done
