package source //nolint:testpackage // matches the package's other in-package tests

import (
	"encoding/json"
	"testing"
	"time"
)

const (
	knownTime    = "2026-06-01T10:00:00Z"
	keyModified  = "modified_at"
	keyPublished = "published_at"
	keyImported  = "imported_at"
)

// The inventory export omits published_at for most GHSCAN-MAL records, so a
// zero time must not reach the JSON output as 0001-01-01T00:00:00Z.
func TestPackageEntryJSONTimes(t *testing.T) {
	t.Parallel()

	known := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		entry PackageEntry
		want  map[string]string
	}{
		{
			name:  "unknown times are omitted",
			entry: PackageEntry{ModifiedAt: known}, //nolint:exhaustruct,exhaustruct_v5 // partial literal on purpose
			want:  map[string]string{keyModified: knownTime},
		},
		{
			name: "known times are kept",
			//nolint:exhaustruct,exhaustruct_v5 // partial literal on purpose
			entry: PackageEntry{ModifiedAt: known, Published: known, ImportedAt: known},
			want: map[string]string{
				keyModified:  knownTime,
				keyPublished: knownTime,
				keyImported:  knownTime,
			},
		},
	}

	for _, scenario := range tests {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()

			payload, err := json.Marshal(scenario.entry)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			var got map[string]any

			err = json.Unmarshal(payload, &got)
			if err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			for _, key := range []string{keyModified, keyPublished, keyImported} {
				want, wantOK := scenario.want[key]
				v, ok := got[key]

				if ok != wantOK || (ok && v != want) {
					t.Fatalf("%s = %v (present=%t), want %q (present=%t): %s", key, v, ok, want, wantOK, payload)
				}
			}
		})
	}
}
