package audit //nolint:testpackage // matches the package's other in-package tests

import (
	"encoding/json"
	"testing"
)

// The inventory export omits published_at for most GHSCAN-MAL records, so a
// zero time must not reach the JSON output as 0001-01-01T00:00:00Z.
func TestFindingJSONOmitsUnknownTimes(t *testing.T) {
	t.Parallel()

	f := Finding{Verdict: "malicious"} //nolint:exhaustruct,exhaustruct_v5 // partial literal on purpose

	payload, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any

	err = json.Unmarshal(payload, &got)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, key := range []string{"published_at", "modified_at"} {
		if _, ok := got[key]; ok {
			t.Fatalf("%s must be omitted when unknown: %s", key, payload)
		}
	}
}
