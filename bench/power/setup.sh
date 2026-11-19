#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")/.."
export GOTOOLCHAIN=local GOWORK=off
go version
go build -mod=readonly -buildvcs=false -trimpath -o power/sync-power ./power/sync
go version -m power/sync-power
sha256sum power/sync-power
