package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConfigHomePopulated(t *testing.T) {
	dir := t.TempDir()
	if configHomePopulated(dir) {
		t.Fatal("empty dir reported populated")
	}

	if err := os.WriteFile(filepath.Join(dir, "traust.yaml"), []byte("feeds:\n  osv_access: api\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !configHomePopulated(dir) {
		t.Fatal("dir with traust.yaml reported unpopulated")
	}

	legacy := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacy, "corpus-config.yaml"), []byte("trees: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !configHomePopulated(legacy) {
		t.Fatal("dir with legacy corpus-config.yaml reported unpopulated")
	}
}

func TestEnsureAnalysisResultsTraustYAMLTemplate(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	// Matches traust v0.44.0 config/traust.example.yaml: locations block is commented out.
	tpl := "# locations:\n#   analysis_results: /srv/traust/analysis-results\n\nfeeds:\n  osv_access: api\n"
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	if err := os.WriteFile(cfgPath, []byte(tpl), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Feeds struct {
			OSVAccess string `yaml:"osv_access"`
		} `yaml:"feeds"`
		Locations struct {
			AnalysisResults string `yaml:"analysis_results"`
		} `yaml:"locations"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("updated traust.yaml invalid YAML: %v\n%s", err, string(data))
	}
	want := filepath.Join(ws, "analysis-results")
	if parsed.Locations.AnalysisResults != want {
		t.Fatalf("locations.analysis_results = %q, want %q", parsed.Locations.AnalysisResults, want)
	}
	if parsed.Feeds.OSVAccess != "api" {
		t.Fatalf("feeds.osv_access = %q, want api", parsed.Feeds.OSVAccess)
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Fatalf("analysis-results dir not created at %s", want)
	}
}

func TestEnsureAnalysisResultsTraustYAMLExistingLocationsBlock(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	initial := "locations:\n  workspace: /tmp/ws\nfeeds:\n  osv_access: api\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Locations struct {
			Workspace       string `yaml:"workspace"`
			AnalysisResults string `yaml:"analysis_results"`
		} `yaml:"locations"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, string(data))
	}
	want := filepath.Join(ws, "analysis-results")
	if parsed.Locations.AnalysisResults != want || parsed.Locations.Workspace != "/tmp/ws" {
		t.Fatalf("parsed locations = %+v, want workspace=/tmp/ws analysis_results=%s", parsed.Locations, want)
	}
}

func TestEnsureAnalysisResultsTraustYAMLPreservesCustom(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	initial := "locations:\n  analysis_results: /custom/results\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != initial {
		t.Fatalf("custom traust.yaml modified:\ngot:  %q\nwant: %q", string(data), initial)
	}
}

func TestEnsureAnalysisResultsLegacyLocationsYAML(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	locPath := filepath.Join(state.ConfigHome, "locations.yaml")
	if err := os.WriteFile(locPath, []byte("analysis_results: \"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(locPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "analysis_results: " + filepath.Join(ws, "analysis-results")
	if !strings.Contains(string(data), want) {
		t.Fatalf("locations.yaml = %q, want substring %q", string(data), want)
	}
}

func TestEnsureAnalysisResultsTraustYAMLInlineEmptyMapping(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	if err := os.WriteFile(cfgPath, []byte("locations: {}\nfeeds:\n  osv_access: api\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed on locations: {}: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Locations struct {
			AnalysisResults string `yaml:"analysis_results"`
		} `yaml:"locations"`
		Feeds struct {
			OSVAccess string `yaml:"osv_access"`
		} `yaml:"feeds"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("updated traust.yaml is invalid YAML: %v\n%s", err, string(data))
	}
	want := filepath.Join(ws, "analysis-results")
	if parsed.Locations.AnalysisResults != want {
		t.Fatalf("locations.analysis_results = %q, want %q", parsed.Locations.AnalysisResults, want)
	}
	if parsed.Feeds.OSVAccess != "api" {
		t.Fatalf("feeds.osv_access = %q, want api", parsed.Feeds.OSVAccess)
	}
}

func TestEnsureAnalysisResultsTraustYAMLNestedMappingUnchanged(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	initial := "locations:\n  exports:\n    analysis_results: /nested/keep\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Locations struct {
			AnalysisResults string `yaml:"analysis_results"`
			Exports         struct {
				AnalysisResults string `yaml:"analysis_results"`
			} `yaml:"exports"`
		} `yaml:"locations"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, string(data))
	}
	want := filepath.Join(ws, "analysis-results")
	if parsed.Locations.AnalysisResults != want {
		t.Fatalf("direct locations.analysis_results = %q, want %q", parsed.Locations.AnalysisResults, want)
	}
	if parsed.Locations.Exports.AnalysisResults != "/nested/keep" {
		t.Fatalf("nested locations.exports.analysis_results = %q, want /nested/keep", parsed.Locations.Exports.AnalysisResults)
	}
}

func TestEnsureAnalysisResultsTraustYAMLSpecialPathChars(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws #with-hash")
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	if err := os.WriteFile(cfgPath, []byte("feeds:\n  osv_access: api\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Locations struct {
			AnalysisResults string `yaml:"analysis_results"`
		} `yaml:"locations"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, string(data))
	}
	want := filepath.Join(ws, "analysis-results")
	if parsed.Locations.AnalysisResults != want {
		t.Fatalf("locations.analysis_results = %q, want %q", parsed.Locations.AnalysisResults, want)
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Fatalf("analysis-results dir not created at %s", want)
	}
}

func TestEnsureAnalysisResultsTraustYAMLTempSymlinkSafe(t *testing.T) {
	ws := t.TempDir()
	state := DefaultState(ws)
	if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(state.ConfigHome, "traust.yaml")
	if err := os.WriteFile(cfgPath, []byte("feeds:\n  osv_access: api\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outside, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, cfgPath+".tmp"); err != nil {
		t.Fatal(err)
	}

	if err := ensureAnalysisResults(state, func(string, ...any) {}); err != nil {
		t.Fatalf("ensureAnalysisResults failed: %v", err)
	}

	victimData, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(victimData) != "keep-me\n" {
		t.Fatalf("symlink target was overwritten: %q", string(victimData))
	}
}

func TestEnsureAnalysisResultsRefusesSymlinkedConfig(t *testing.T) {
	for _, name := range []string{"traust.yaml", "locations.yaml"} {
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			state := DefaultState(ws)
			if err := os.MkdirAll(state.ConfigHome, 0o755); err != nil {
				t.Fatal(err)
			}
			secret := filepath.Join(t.TempDir(), "private.yaml")
			body := "feeds:\n  osv_access: api\nanalysis_results: \"\"\n"
			if err := os.WriteFile(secret, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(state.ConfigHome, name)
			if err := os.Symlink(secret, cfgPath); err != nil {
				t.Fatal(err)
			}

			err := ensureAnalysisResults(state, func(string, ...any) {})
			if err == nil {
				t.Fatalf("expected error for symlinked %s, got nil", name)
			}
			fi, statErr := os.Lstat(cfgPath)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("symlink %s was replaced with mode %v", name, fi.Mode())
			}
		})
	}
}
