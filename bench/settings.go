package bench

import (
	_ "embed"
	"encoding/csv"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

//go:embed settings.csv
var settingsCSV string

type Setting struct {
	Service           string
	D, T, K, NymCount int
	E                 float64
}

// var KList = []int{5, 10, 15, 20}
var KList = []int{5}

func Settings() ([]Setting, error) {
	records, err := csv.NewReader(strings.NewReader(settingsCSV)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("settings.csv: missing T column")
	}
	serviceColumn := slices.Index(records[0], "service")
	if serviceColumn < 0 {
		return nil, fmt.Errorf("settings.csv: missing service column")
	}
	dColumn := slices.Index(records[0], "D")
	if dColumn < 0 {
		return nil, fmt.Errorf("settings.csv: missing D column")
	}
	eColumn := slices.Index(records[0], "E")
	if eColumn < 0 {
		return nil, fmt.Errorf("settings.csv: missing E column")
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
		d, err := strconv.Atoi(strings.TrimSpace(record[dColumn]))
		if err != nil || d < 1 {
			return nil, fmt.Errorf("settings.csv: invalid D %q", record[dColumn])
		}
		e, err := strconv.ParseFloat(strings.TrimSpace(record[eColumn]), 64)
		if err != nil || e < 1 || math.IsNaN(e) || math.IsInf(e, 0) {
			return nil, fmt.Errorf("settings.csv: invalid E %q", record[eColumn])
		}
		t, err := strconv.Atoi(strings.TrimSpace(record[tColumn]))
		if err != nil || t < 1 {
			return nil, fmt.Errorf("settings.csv: invalid T %q", record[tColumn])
		}
		nymCount, err := strconv.Atoi(strings.TrimSpace(record[nymColumn]))
		if err != nil || nymCount < 0 {
			return nil, fmt.Errorf("settings.csv: invalid ΔL %q", record[nymColumn])
		}
		for _, k := range KList {
			settings = append(settings, Setting{Service: strings.TrimSpace(record[serviceColumn]), D: d, E: e, T: t, K: k, NymCount: nymCount})
		}
	}
	return settings, nil
}
