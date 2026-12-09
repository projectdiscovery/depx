//nolint:testpackage // drives the unexported extractFromSource to check the extractor output against the index
package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/depx/internal/inventory" //nolint:depguard // AddRecord is how the export builds the index
	"github.com/projectdiscovery/depx/internal/malindex"  //nolint:depguard // the index under test
)

const gomodRequiresMalicious = `module example.com/demo

go 1.25

require github.com/onuragtas/docker-env v1.0.278

require (
	github.com/onuragtas/docker-env/v2 v2.0.1 // indirect
	github.com/example/pseudo v0.0.0-20260805040439-27421527967b
	github.com/example/swapped v1.0.0
)

replace github.com/example/swapped => github.com/onuragtas/replaced v1.0.280
`

// Regression for a go.mod that requires a version listed as malicious
// auditing as clean: the go.mod extractor drops the "v" from module versions,
// while the export lists them with it.
func TestGoModRequiresMatchMaliciousVersions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "go.mod")

	err := os.WriteFile(path, []byte(gomodRequiresMalicious), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	idx := malindex.NewEmptyMaliciousIndex()

	for name, versions := range map[string][]string{
		"github.com/onuragtas/docker-env":    {"v1.0.278"},
		"github.com/onuragtas/docker-env/v2": {"v2.0.1"},
		"github.com/example/pseudo":          {"v0.0.0-20260805040439-27421527967b"},
		"github.com/onuragtas/replaced":      {"v1.0.280"},
	} {
		rec := new(inventory.Record)
		rec.Ecosystem = "go"
		rec.Name = name
		rec.IDs = []string{"GHSCAN-MAL-" + name}
		rec.AffectedVersions = versions
		idx.AddRecord(*rec)
	}

	deps, err := extractFromSource(context.Background(), dir, path, SourceTypeLockfile, "")
	if err != nil {
		t.Fatal(err)
	}

	flagged := map[string]bool{}

	for _, dep := range deps {
		if len(idx.Match(dep.Ecosystem, dep.Name, dep.Version)) > 0 {
			flagged[dep.Name] = true
		}
	}

	for _, name := range []string{
		"github.com/onuragtas/docker-env",
		"github.com/onuragtas/docker-env/v2",
		"github.com/example/pseudo",
		"github.com/onuragtas/replaced",
	} {
		if !flagged[name] {
			t.Errorf("%s not flagged; extracted deps: %+v", name, deps)
		}
	}
}
