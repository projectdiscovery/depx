//go:build unix

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
)

func TestDiscoverLockfilesUnix(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "package-lock.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := discoverLockfilesUnix(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || filepath.Base(got[0]) != "package-lock.json" {
		t.Fatalf("unexpected lockfiles: %+v", got)
	}
}

func TestDiscoverLockfilesUnixSkipsGoModCache(t *testing.T) {
	root := t.TempDir()
	modCache := filepath.Join(root, "go", "pkg", "mod", "github.com", "foo@v1.0.0")
	project := filepath.Join(root, "go", "src", "app")
	if err := os.MkdirAll(modCache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modCache, "go.mod"), []byte("module github.com/foo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	projectLock := filepath.Join(project, "go.mod")
	if err := os.WriteFile(projectLock, []byte("module example.com/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := discoverLockfilesUnix(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != projectLock {
		t.Fatalf("expected project lockfile only, got %v", got)
	}
}

// Real-world lockfiles are often capitalized (Cargo.lock, Gemfile.lock,
// Pipfile.lock), so discovery must match names case-insensitively, as
// lockfile.IsRootName and the filepath.WalkDir fallback do.
func TestDiscoverLockfilesUnixMatchesNamesCaseInsensitively(t *testing.T) {
	t.Parallel()

	names := []string{
		"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
		"poetry.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock",
		"pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile",
		"uv.lock", "pdm.lock", "bun.lock",
		"PIPFILE.LOCK", "CARGO.LOCK", "GEMFILE.LOCK",
	}
	root := t.TempDir()
	want := make([]string, 0, len(names))

	for i, name := range names {
		dir := filepath.Join(root, fmt.Sprintf("p%d", i))

		err := os.MkdirAll(dir, 0o750)
		if err != nil {
			t.Fatal(err)
		}

		path := filepath.Join(dir, name)

		err = os.WriteFile(path, []byte("{}"), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		want = append(want, path)
	}

	sort.Strings(want)

	got, err := discoverLockfilesUnix(root)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(got, want) {
		t.Fatalf("find: got %d lockfiles, want %d\n got: %v\nwant: %v", len(got), len(want), got, want)
	}

	walked, err := discoverLockfilesWalk(root, nil)
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(walked)

	if !slices.Equal(got, walked) {
		t.Fatalf("find and walk disagree\n find: %v\n walk: %v", got, walked)
	}
}
