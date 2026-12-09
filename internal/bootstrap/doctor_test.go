package bootstrap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorEngineImportProbe(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}

	writeStubs := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	runProbe := func(t *testing.T, pythonPath string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), py, "-c", engineImportProbe)
		cmd.Env = append(os.Environ(), "PYTHONPATH="+pythonPath)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	t.Run("broken traust_core does not fall back to traust_engine", func(t *testing.T) {
		dir := writeStubs(t, map[string]string{
			"traust/__init__.py":  "",
			"traust/cli.py":       "",
			"traust_contracts.py": "",
			"traust_core.py":      "raise ImportError('broken internal dependency')\n",
			"traust_engine.py":    "# working legacy engine\n",
		})
		out, err := runProbe(t, dir)
		if err == nil {
			t.Fatalf("expected failure for broken traust_core, got success: %q", out)
		}
		if !strings.Contains(out, "broken internal dependency") {
			t.Fatalf("unexpected error output: %q", out)
		}
	})

	t.Run("healthy traust_core succeeds", func(t *testing.T) {
		dir := writeStubs(t, map[string]string{
			"traust/__init__.py":  "",
			"traust/cli.py":       "",
			"traust_contracts.py": "",
			"traust_core.py":      "",
		})
		out, err := runProbe(t, dir)
		if err != nil {
			t.Fatalf("expected success for traust_core, got err=%v out=%q", err, out)
		}
		if out != "traust_core" {
			t.Fatalf("out = %q, want traust_core", out)
		}
	})

	t.Run("missing traust_core falls back to traust_engine", func(t *testing.T) {
		dir := writeStubs(t, map[string]string{
			"traust/__init__.py":  "",
			"traust/cli.py":       "",
			"traust_contracts.py": "",
			"traust_engine.py":    "",
		})
		out, err := runProbe(t, dir)
		if err != nil {
			t.Fatalf("expected fallback to traust_engine, got err=%v out=%q", err, out)
		}
		if out != "traust_engine" {
			t.Fatalf("out = %q, want traust_engine", out)
		}
	})
}
