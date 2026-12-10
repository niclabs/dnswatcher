package analyzer

import "sort"

// NSSerialResult stores the SOA serial observed from one authoritative server.
type NSSerialResult struct {
	Server string  `json:"server"`
	Serial *uint32 `json:"serial,omitempty"`
	Error  string  `json:"error,omitempty"`
}

// SOASerialFrequencyEntry summarizes one distinct serial observed in a run.
type SOASerialFrequencyEntry struct {
	Serial    uint32   `json:"serial"`
	Frequency int      `json:"frequency"`
	Servers   []string `json:"servers"`
	IsHighest bool     `json:"is_highest"`
	IsModal   bool     `json:"is_modal"`
}

// SOASyncDiagnosis summarizes serial distribution and measurement coverage.
type SOASyncDiagnosis struct {
	IsSynchronized       bool                      `json:"is_synchronized"`
	DistinctSerialCount  int                       `json:"distinct_serial_count"`
	TotalServers         int                       `json:"total_servers"`
	ResponsiveServers    int                       `json:"responsive_servers"`
	HighestSerial        *uint32                   `json:"highest_serial,omitempty"`
	ModalSerial          *uint32                   `json:"modal_serial,omitempty"`
	HasModalTie          bool                      `json:"has_modal_tie"`
	SerialOrderAmbiguous bool                      `json:"serial_order_ambiguous"`
	HasMismatch          bool                      `json:"has_mismatch"`
	Frequencies          []SOASerialFrequencyEntry `json:"frequencies"`
	OutOfSyncServers     []NSSerialResult          `json:"out_of_sync_servers"`
	UnverifiableServers  []NSSerialResult          `json:"unverifiable_servers"`
}

// ValidateSerialSync summarizes observed serials and uses RFC 1982 arithmetic
// to select a newest serial only when it is unambiguous.
func ValidateSerialSync(results []NSSerialResult) SOASyncDiagnosis {
	diagnosis := SOASyncDiagnosis{
		TotalServers:        len(results),
		Frequencies:         []SOASerialFrequencyEntry{},
		OutOfSyncServers:    []NSSerialResult{},
		UnverifiableServers: []NSSerialResult{},
	}

	serversBySerial := make(map[uint32][]string)
	for _, result := range results {
		if result.Error != "" || result.Serial == nil {
			reason := result.Error
			if reason == "" {
				reason = "missing_soa_serial"
			}
			diagnosis.UnverifiableServers = append(diagnosis.UnverifiableServers, NSSerialResult{
				Server: result.Server,
				Error:  reason,
			})
			continue
		}
		serversBySerial[*result.Serial] = append(serversBySerial[*result.Serial], result.Server)
		diagnosis.ResponsiveServers++
	}
	sort.Slice(diagnosis.UnverifiableServers, func(i, j int) bool {
		return diagnosis.UnverifiableServers[i].Server < diagnosis.UnverifiableServers[j].Server
	})

	for serial, servers := range serversBySerial {
		sort.Strings(servers)
		diagnosis.Frequencies = append(diagnosis.Frequencies, SOASerialFrequencyEntry{
			Serial:    serial,
			Frequency: len(servers),
			Servers:   servers,
		})
	}
	sort.Slice(diagnosis.Frequencies, func(i, j int) bool {
		if diagnosis.Frequencies[i].Frequency != diagnosis.Frequencies[j].Frequency {
			return diagnosis.Frequencies[i].Frequency > diagnosis.Frequencies[j].Frequency
		}
		return diagnosis.Frequencies[i].Serial > diagnosis.Frequencies[j].Serial
	})

	diagnosis.DistinctSerialCount = len(diagnosis.Frequencies)
	diagnosis.HasMismatch = diagnosis.DistinctSerialCount > 1
	if diagnosis.DistinctSerialCount == 0 {
		return diagnosis
	}

	modal := diagnosis.Frequencies[0].Serial
	diagnosis.ModalSerial = &modal
	diagnosis.Frequencies[0].IsModal = true
	if diagnosis.DistinctSerialCount > 1 {
		diagnosis.HasModalTie = diagnosis.Frequencies[0].Frequency == diagnosis.Frequencies[1].Frequency
	}

	highest, found := newestSerial(serversBySerial)
	if found {
		diagnosis.HighestSerial = &highest
		for i := range diagnosis.Frequencies {
			diagnosis.Frequencies[i].IsHighest = diagnosis.Frequencies[i].Serial == highest
		}
		for _, result := range results {
			if result.Error == "" && result.Serial != nil && *result.Serial != highest {
				diagnosis.OutOfSyncServers = append(diagnosis.OutOfSyncServers, result)
			}
		}
		sort.Slice(diagnosis.OutOfSyncServers, func(i, j int) bool {
			return diagnosis.OutOfSyncServers[i].Server < diagnosis.OutOfSyncServers[j].Server
		})
	} else if diagnosis.DistinctSerialCount > 1 {
		diagnosis.SerialOrderAmbiguous = true
	}

	diagnosis.IsSynchronized = diagnosis.DistinctSerialCount == 1 &&
		len(diagnosis.UnverifiableServers) == 0
	return diagnosis
}

func newestSerial(serversBySerial map[uint32][]string) (uint32, bool) {
	if len(serversBySerial) == 1 {
		for serial := range serversBySerial {
			return serial, true
		}
	}

	for candidate := range serversBySerial {
		isNewest := true
		for other := range serversBySerial {
			if candidate != other && !serialIsNewer(candidate, other) {
				isNewest = false
				break
			}
		}
		if isNewest {
			return candidate, true
		}
	}
	return 0, false
}

func serialIsNewer(a, b uint32) bool {
	difference := a - b
	return difference > 0 && difference < 1<<31
}
