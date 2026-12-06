package cmd

import (
	"bytes"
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
	renderFindingsTable(&out, &sci.FindingsList{
		Findings: []sci.Finding{{
			ID: "R-1", Title: "SQL injection", Severity: "critical",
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
