package bench

import (
	_ "embed"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

//go:embed settings.csv
var settingsCSV string

type Setting struct {
	T, K, NymCount int
}

func Settings() ([]Setting, error) {
	records, err := csv.NewReader(strings.NewReader(settingsCSV)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("settings.csv: missing T column")
	}
	tColumn := slices.Index(records[0], "T")
	if tColumn < 0 {
		return nil, fmt.Errorf("settings.csv: missing T column")
	}
	nymColumn := slices.Index(records[0], "ΔL")
	if nymColumn < 0 {
		return nil, fmt.Errorf("settings.csv: missing ΔL column")
	}

	settings := make([]Setting, 0, 4*(len(records)-1))
	for _, record := range records[1:] {
		t, err := strconv.Atoi(strings.TrimSpace(record[tColumn]))
		if err != nil || t < 1 {
			return nil, fmt.Errorf("settings.csv: invalid T %q", record[tColumn])
		}
		nymCount, err := strconv.Atoi(strings.TrimSpace(record[nymColumn]))
		if err != nil || nymCount < 0 {
			return nil, fmt.Errorf("settings.csv: invalid ΔL %q", record[nymColumn])
		}
		for _, k := range []int{5, 10, 15, 20} {
			settings = append(settings, Setting{T: t, K: k, NymCount: nymCount})
		}
	}
	return settings, nil
}
