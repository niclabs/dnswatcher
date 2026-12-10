package analyzer

import "testing"

func TestValidateSerialSyncDeterministic(t *testing.T) {
	majority := uint32(2026110801)
	outdated := uint32(2026110800)

	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns1.nic.cl", Serial: &outdated},
		{Server: "ns2.nic.cl", Serial: &majority},
		{Server: "ns3.nic.cl", Serial: &majority},
		{Server: "ns4.nic.cl", Error: "ns_unverifiable_error"},
	})

	if !diagnosis.HasMismatch {
		t.Fatal("expected a serial mismatch")
	}
	if diagnosis.HighestSerial == nil || *diagnosis.HighestSerial != majority {
		t.Fatalf("highest serial = %v, want %d", diagnosis.HighestSerial, majority)
	}
	if len(diagnosis.OutOfSyncServers) != 1 || diagnosis.OutOfSyncServers[0].Server != "ns1.nic.cl" {
		t.Fatalf("out-of-sync servers = %#v", diagnosis.OutOfSyncServers)
	}
	if len(diagnosis.UnverifiableServers) != 1 || diagnosis.UnverifiableServers[0].Server != "ns4.nic.cl" ||
		diagnosis.UnverifiableServers[0].Error != "ns_unverifiable_error" {
		t.Fatalf("unverifiable servers = %#v", diagnosis.UnverifiableServers)
	}
	if diagnosis.DistinctSerialCount != 2 || diagnosis.TotalServers != 4 || diagnosis.ResponsiveServers != 3 {
		t.Fatalf("counts = distinct:%d total:%d responsive:%d", diagnosis.DistinctSerialCount, diagnosis.TotalServers, diagnosis.ResponsiveServers)
	}
	if diagnosis.Frequencies[0].Serial != majority || diagnosis.Frequencies[0].Frequency != 2 ||
		len(diagnosis.Frequencies[0].Servers) != 2 || !diagnosis.Frequencies[0].IsModal || !diagnosis.Frequencies[0].IsHighest {
		t.Fatalf("first frequency entry = %#v", diagnosis.Frequencies[0])
	}
}

func TestValidateSerialSyncModalTieUsesStableNumericTieBreak(t *testing.T) {
	first := uint32(10)
	second := uint32(20)

	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns1.example", Serial: &first},
		{Server: "ns2.example", Serial: &second},
	})

	if diagnosis.ModalSerial == nil || *diagnosis.ModalSerial != second {
		t.Fatalf("modal serial = %v, want %d", diagnosis.ModalSerial, second)
	}
	if !diagnosis.HasModalTie {
		t.Fatal("expected a modal tie")
	}
	if diagnosis.HighestSerial == nil || *diagnosis.HighestSerial != second {
		t.Fatalf("highest serial = %v, want %d", diagnosis.HighestSerial, second)
	}
}

func TestValidateSerialSyncHandlesRFC1982Wraparound(t *testing.T) {
	old := uint32(4294967295)
	current := uint32(0)
	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns-old.example", Serial: &old},
		{Server: "ns-current.example", Serial: &current},
	})

	if diagnosis.HighestSerial == nil || *diagnosis.HighestSerial != current {
		t.Fatalf("highest serial = %v, want %d", diagnosis.HighestSerial, current)
	}
	if len(diagnosis.OutOfSyncServers) != 1 || diagnosis.OutOfSyncServers[0].Server != "ns-old.example" {
		t.Fatalf("out-of-sync servers = %#v", diagnosis.OutOfSyncServers)
	}
}

func TestValidateSerialSyncReportsAmbiguousRFC1982Order(t *testing.T) {
	first := uint32(0)
	second := uint32(1 << 31)
	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns1.example", Serial: &first},
		{Server: "ns2.example", Serial: &second},
	})

	if !diagnosis.SerialOrderAmbiguous || diagnosis.HighestSerial != nil {
		t.Fatalf("ambiguous=%v highest=%v, want ambiguous and no highest", diagnosis.SerialOrderAmbiguous, diagnosis.HighestSerial)
	}
	if !diagnosis.HasMismatch || len(diagnosis.OutOfSyncServers) != 0 {
		t.Fatalf("mismatch=%v out-of-sync=%#v, want mismatch with no arbitrarily selected stale server", diagnosis.HasMismatch, diagnosis.OutOfSyncServers)
	}
}

func TestValidateSerialSyncKeepsUnverifiableServersVisible(t *testing.T) {
	serial := uint32(2026110801)
	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns1.example", Serial: &serial},
		{Server: "ns2.example", Error: "ns_unverifiable_error"},
	})

	if diagnosis.IsSynchronized {
		t.Fatal("expected an unverifiable server to prevent a synchronized status")
	}
	if len(diagnosis.UnverifiableServers) != 1 || diagnosis.UnverifiableServers[0].Server != "ns2.example" ||
		diagnosis.UnverifiableServers[0].Error != "ns_unverifiable_error" {
		t.Fatalf("unverifiable servers = %#v", diagnosis.UnverifiableServers)
	}
}

func TestValidateSerialSyncRecordsMissingSerialAsUnverifiable(t *testing.T) {
	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns2.example"},
		{Server: "ns1.example", Error: "soa_query_failed"},
	})

	if len(diagnosis.UnverifiableServers) != 2 {
		t.Fatalf("unverifiable servers = %#v, want two entries", diagnosis.UnverifiableServers)
	}
	if diagnosis.UnverifiableServers[0].Server != "ns1.example" ||
		diagnosis.UnverifiableServers[0].Error != "soa_query_failed" {
		t.Fatalf("first unverifiable server = %#v", diagnosis.UnverifiableServers[0])
	}
	if diagnosis.UnverifiableServers[1].Server != "ns2.example" ||
		diagnosis.UnverifiableServers[1].Error != "missing_soa_serial" {
		t.Fatalf("second unverifiable server = %#v", diagnosis.UnverifiableServers[1])
	}
}

func TestValidateSerialSyncOneSerialIsSynchronized(t *testing.T) {
	serial := uint32(2026120901)
	diagnosis := ValidateSerialSync([]NSSerialResult{
		{Server: "ns2.example", Serial: &serial},
		{Server: "ns1.example", Serial: &serial},
	})

	if !diagnosis.IsSynchronized || diagnosis.DistinctSerialCount != 1 {
		t.Fatalf("diagnosis = %#v, want one synchronized serial", diagnosis)
	}
	if diagnosis.HighestSerial == nil || *diagnosis.HighestSerial != serial ||
		diagnosis.ModalSerial == nil || *diagnosis.ModalSerial != serial {
		t.Fatalf("highest/modal serial = %v/%v, want %d", diagnosis.HighestSerial, diagnosis.ModalSerial, serial)
	}
	if diagnosis.Frequencies[0].Frequency != 2 || diagnosis.Frequencies[0].Servers[0] != "ns1.example" {
		t.Fatalf("frequency entry = %#v", diagnosis.Frequencies[0])
	}
}

func TestValidateSerialSyncEmptyResultsAreNotSynchronized(t *testing.T) {
	diagnosis := ValidateSerialSync(nil)

	if diagnosis.IsSynchronized || diagnosis.TotalServers != 0 || diagnosis.ResponsiveServers != 0 {
		t.Fatalf("empty result diagnosis = %#v", diagnosis)
	}
	if diagnosis.Frequencies == nil || diagnosis.OutOfSyncServers == nil || diagnosis.UnverifiableServers == nil {
		t.Fatal("empty result slices should be non-nil")
	}
}
