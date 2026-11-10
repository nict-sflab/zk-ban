package core

var MaxSession = 5
var MaxPeriod = 30

const (
	// Depth of the shared Merkle path above each adjacent leaf pair.
	AccumulatorDepth     = 3
	AccumulatorGroupSize = 1 << AccumulatorDepth
)
