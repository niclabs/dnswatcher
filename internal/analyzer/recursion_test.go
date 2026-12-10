package analyzer

import "testing"

func TestValidateOpenRecursion(t *testing.T) {
	isTrue := true
	isFalse := false

	tests := []struct {
		name         string
		result       RecursionCheckResult
		expectedRisk bool
		vulnerable   int
		unverifiable int
	}{
		{
			name: "authoritative server without recursion",
			result: RecursionCheckResult{
				Server:             "ns1.example",
				Authoritative:      &isTrue,
				RecursionAvailable: &isFalse,
			},
		},
		{
			name: "authoritative server with recursion",
			result: RecursionCheckResult{
				Server:             "ns2.example",
				Authoritative:      &isTrue,
				RecursionAvailable: &isTrue,
			},
			expectedRisk: true,
			vulnerable:   1,
		},
		{
			name: "recursion available flag is sufficient to report risk",
			result: RecursionCheckResult{
				Server:             "ns3.example",
				Authoritative:      &isFalse,
				RecursionAvailable: &isTrue,
			},
			expectedRisk: true,
			vulnerable:   1,
		},
		{
			name: "network error",
			result: RecursionCheckResult{
				Server: "ns4.example",
				Error:  "ns_unverifiable_error",
			},
			unverifiable: 1,
		},
		{
			name: "missing recursion flag is unverifiable",
			result: RecursionCheckResult{
				Server: "ns5.example",
			},
			unverifiable: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			diagnosis := ValidateOpenRecursion([]RecursionCheckResult{test.result})
			if diagnosis.OpenRecursionRisk != test.expectedRisk {
				t.Fatalf("risk = %v, want %v", diagnosis.OpenRecursionRisk, test.expectedRisk)
			}
			if len(diagnosis.VulnerableRecursionServers) != test.vulnerable {
				t.Fatalf("vulnerable servers = %d, want %d", len(diagnosis.VulnerableRecursionServers), test.vulnerable)
			}
			if len(diagnosis.UnverifiableServers) != test.unverifiable {
				t.Fatalf("unverifiable servers = %d, want %d", len(diagnosis.UnverifiableServers), test.unverifiable)
			}
		})
	}
}
