package cmd

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/traust-security/traust-cli/internal/sci"
)

func TestSciCommandGroupRegistered(t *testing.T) {
	var sciCmd *cobra.Command
	for _, c := range rootCmd.Commands() {
		if c.Name() == "sci" {
			sciCmd = c
		}
	}
	if sciCmd == nil {
		t.Fatal("sci command group not registered on the root command")
	}
	want := map[string]bool{"login": false, "logout": false, "status": false, "inventory": false, "findings": false}
	for _, c := range sciCmd.Commands() {
		delete(want, c.Name())
	}
	if len(want) != 0 {
		t.Fatalf("sci command group missing subcommands: %v", want)
	}
}

func TestSciInventorySubcommandsRegistered(t *testing.T) {
	for _, c := range sciCmd.Commands() {
		if c.Name() != "inventory" {
			continue
		}
		want := map[string]bool{"list": false, "get": false}
		for _, sub := range c.Commands() {
			delete(want, sub.Name())
		}
		if len(want) != 0 {
			t.Fatalf("inventory missing subcommands: %v", want)
		}
	}
}

func TestSciFindingsSubcommandsRegistered(t *testing.T) {
	for _, c := range sciCmd.Commands() {
		if c.Name() != "findings" {
			continue
		}
		want := map[string]bool{"list": false}
		for _, sub := range c.Commands() {
			delete(want, sub.Name())
		}
		if len(want) != 0 {
			t.Fatalf("findings missing subcommands: %v", want)
		}
	}
}

func TestRenderInventoryTable(t *testing.T) {
	var out bytes.Buffer
	renderInventoryTable(&out, &sci.InventoryList{
		Items: []sci.InventoryItem{{
			ID: "11111111-1111-1111-1111-111111111111", RepoURL: "https://github.com/acme/widgets",
			Source: "collector-github", Status: "active", LastSeenAt: "2026-12-01T00:00:00Z",
		}},
		Total: 1,
	})
	text := out.String()
	for _, want := range []string{"REPOSITORY", "https://github.com/acme/widgets", "collector-github", "active", "1 item(s)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("inventory table missing %q:\n%s", want, text)
		}
	}
}

func TestRenderFindingsTable(t *testing.T) {
	var out bytes.Buffer
	critical := "critical"
	renderFindingsTable(&out, &sci.FindingsList{
		Findings: []sci.Finding{{
			ID: "R-1", Title: "SQL injection", EffectiveSeverity: &critical,
			Disposition: &struct {
				Validity   string `json:"validity"`
				Resolution string `json:"resolution"`
			}{Validity: "valid", Resolution: "confirmed"},
		}},
		Total: 1,
	})
	text := out.String()
	for _, want := range []string{"SEVERITY", "critical", "valid", "SQL injection", "1 finding(s)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("findings table missing %q:\n%s", want, text)
		}
	}
}

// sciFindingsRow decodes an SCI findings body the way `traust sci findings
// list` does, renders the table, and returns the one data row's columns
// keyed by header.
func sciFindingsRow(t *testing.T, body string) (map[string]string, string) {
	t.Helper()
	var list sci.FindingsList
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	renderFindingsTable(&out, &list)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want header, one row, total; got:\n%s", out.String())
	}
	header := regexp.MustCompile(`\S+`).FindAllStringIndex(lines[0], -1)
	row := map[string]string{}
	for i, span := range header {
		end := len(lines[1])
		if i+1 < len(header) {
			end = header[i+1][0]
		}
		if span[0] < len(lines[1]) {
			row[lines[0][span[0]:span[1]]] = strings.TrimSpace(lines[1][span[0]:min(end, len(lines[1]))])
		}
	}
	return row, out.String()
}

// The SEVERITY column is core's effective severity (CVSS plan step 8, D21),
// never the occurrence's scanner-reported `severity`: SCI development serves
// the scanner's word there (findings_core.go coreFindingSeverity).
func TestRenderFindingsTableShowsEffectiveSeverityNotScanner(t *testing.T) {
	row, text := sciFindingsRow(t, `{"findings":[{
		"id":"R-1","title":"Heap overflow in parser","severity":"low",
		"effective_severity":"high",
		"cvss_severity":{"severity":"high","basis":"authority","score":"7.5","source":"vendor","conflict":false,
			"selected":{"source":"vendor","version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H","score":"7.5","band":"high",
				"publisher":{"name":"Example Vendor","namespace":"https://vendor.example"}},
			"authority_scores":[]}
	}],"total":1,"onboarded":true}`)
	if row["SEVERITY"] != "high" {
		t.Fatalf("SEVERITY = %q, want core's effective severity %q (not the scanner's %q):\n%s", row["SEVERITY"], "high", "low", text)
	}
	if regexp.MustCompile(`\blow\b`).MatchString(text) {
		t.Fatalf("the scanner-reported severity leaked into the table:\n%s", text)
	}
	if got, want := row["BASIS"], "authority 7.5 · Example Vendor"; got != want {
		t.Fatalf("BASIS = %q, want %q:\n%s", got, want, text)
	}
}

// No effective severity from core reads unrated; the scanner's word is never
// the fallback, and no basis is invented.
func TestRenderFindingsTableNeverFallsBackToScannerSeverity(t *testing.T) {
	row, text := sciFindingsRow(t, `{"findings":[{"id":"R-2","title":"Weak hash","severity":"critical","effective_severity":null}],"total":1,"onboarded":true}`)
	if row["SEVERITY"] != "unrated" {
		t.Fatalf("SEVERITY = %q, want unrated:\n%s", row["SEVERITY"], text)
	}
	if regexp.MustCompile(`\bcritical\b`).MatchString(text) {
		t.Fatalf("fell back to the scanner-reported severity:\n%s", text)
	}
	if row["BASIS"] != "-" {
		t.Fatalf("BASIS = %q, want - when core states none:\n%s", row["BASIS"], text)
	}
}

// The basis names the selected statement's source when no vendor publisher
// rides along, and omits a score core did not state.
func TestRenderFindingsTableBasisWithoutPublisherOrScore(t *testing.T) {
	row, text := sciFindingsRow(t, `{"findings":[
		{"id":"R-3","title":"Path traversal","severity":"medium","effective_severity":"critical",
		 "cvss_severity":{"basis":"authority","score":"9.8","source":"nist","selected":{"source":"nist","score":"9.8"},"authority_scores":[]}}
	],"total":1,"onboarded":true}`)
	if row["SEVERITY"] != "critical" || row["BASIS"] != "authority 9.8 · nist" {
		t.Fatalf("row = %v:\n%s", row, text)
	}
	row, text = sciFindingsRow(t, `{"findings":[
		{"id":"R-4","title":"Hardcoded secret","severity":"high","effective_severity":"high",
		 "cvss_severity":{"basis":"judgement","score":null,"source":null,"authority_scores":[]}}
	],"total":1,"onboarded":true}`)
	if row["SEVERITY"] != "high" || row["BASIS"] != "judgement" {
		t.Fatalf("row = %v:\n%s", row, text)
	}
}

func TestShortID(t *testing.T) {
	if got := shortID("11111111-2222-3333"); got != "11111111" {
		t.Fatalf("shortID = %q", got)
	}
	if got := shortID("short"); got != "short" {
		t.Fatalf("shortID = %q", got)
	}
}

func TestSciLoginHelpListsFlowFlag(t *testing.T) {
	buf := new(bytes.Buffer)
	sciLoginCmd.SetOut(buf)
	sciLoginCmd.SetArgs([]string{"--help"})
	_ = sciLoginCmd.Help()
	if !strings.Contains(buf.String(), "--flow") {
		t.Fatalf("login help missing --flow:\n%s", buf.String())
	}
}
