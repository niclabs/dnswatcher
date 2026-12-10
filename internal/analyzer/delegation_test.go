package analyzer

import (
	"reflect"
	"testing"
)

func TestCompareNS(t *testing.T) {
	got := CompareNS([]string{"NS1.Example.", "ns2.example"}, []string{"ns1.example", "NS3.Example."})
	if got.Status != "warning" {
		t.Fatalf("status = %q", got.Status)
	}
	if !reflect.DeepEqual(got.MissingInPrimary, []string{"ns3.example"}) {
		t.Fatalf("missing in primary = %#v", got.MissingInPrimary)
	}
	if !reflect.DeepEqual(got.MissingInParent, []string{"ns2.example"}) {
		t.Fatalf("missing in parent = %#v", got.MissingInParent)
	}
}

func TestCompareNSEmptySetIsUnverifiable(t *testing.T) {
	tests := []struct {
		name    string
		primary []string
		parent  []string
	}{
		{name: "both empty"},
		{name: "primary empty", parent: []string{"ns1.example"}},
		{name: "parent empty", primary: []string{"ns1.example"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := CompareNS(test.primary, test.parent)
			if got.Status != "warning" || got.Message != "delegation_unverifiable" {
				t.Fatalf("status/message = %q/%q, want warning/delegation_unverifiable", got.Status, got.Message)
			}
		})
	}
}
