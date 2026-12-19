package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/spf13/cobra"

	"github.com/traust-security/traust-cli/internal/bootstrap"
	"github.com/traust-security/traust-cli/internal/sci"
)

func printJSON(cmd *cobra.Command, value any) {
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fatalf(1, "encoding output: %v", err)
	}
	fmt.Fprintln(cmd.OutOrStdout(), string(out))
}

// traust sci — the user's API access to SCI, with the same permissions as
// the console (foundry#171). The CLI authenticates once (device code or
// PKCE loopback, auto-selected from the issuer's discovery document), holds
// the token, and issues the read-only v1 queries. No scoping: the token is
// the user, with the user's permissions.
var sciFlags struct {
	url      string
	issuer   string
	clientID string
	listen   string
	flow     string
	json     bool
}

var sciCmd = &cobra.Command{
	Use:   "sci",
	Short: "Talk to SCI's API as yourself (foundry#171)",
	Long: `Authenticate against SCI's OIDC issuer and issue read-only queries
with your console-equivalent permissions. Login uses RFC 8628 device code
when the issuer advertises it (auto-detected at login), otherwise an
authorization-code + PKCE loopback flow. The credential lives in the OS
keychain when available, otherwise in a 0600 file under the workspace.

Proof of concept alongside foundry#171 — not for merge until the plan is
approved.`,
}

var sciLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate to SCI (device code or PKCE loopback)",
	Run: func(cmd *cobra.Command, args []string) {
		url := sciURL(cmd)
		issuer := sciIssuer(cmd)
		if issuer == "" {
			fatalf(1, "no issuer — pass --issuer or set SCI_ISSUER_URL (this is the console's OIDC issuer)")
		}
		store := sciStore(cmd)
		creds, err := sci.Login(cmd.Context(), sci.LoginOptions{
			SCIURL:     url,
			Issuer:     issuer,
			ClientID:   sciFlags.clientID,
			Flow:       sci.Flow(sciFlags.flow),
			ListenAddr: sciFlags.listen,
			Out:        os.Stderr,
		})
		if err != nil {
			fatalf(1, "login: %v", err)
		}
		if err := store.Save(creds); err != nil {
			fatalf(1, "saving the credential: %v", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "signed in to %s as %s (credential stored in %s)\n", url, creds.Issuer, store.Name())
	},
}

var sciLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Revoke the server-side session and delete the local credential",
	Run: func(cmd *cobra.Command, args []string) {
		store := sciStore(cmd)
		creds, err := store.Load()
		if errors.Is(err, sci.ErrNotLoggedIn) {
			fmt.Fprintln(cmd.OutOrStdout(), "not logged in")
			return
		}
		if err != nil {
			fatalf(1, "%v", err)
		}
		if err := sci.Logout(cmd.Context(), nil, creds); err != nil {
			// Best effort: the server session expires on its own horizon.
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: server-side revoke failed: %v\n", err)
		}
		if err := store.Delete(); err != nil {
			fatalf(1, "deleting the credential: %v", err)
		}
		fmt.Fprintln(cmd.OutOrStdout(), "logged out")
	},
}

var sciStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the stored credential and who SCI sees it as",
	Run: func(cmd *cobra.Command, args []string) {
		store := sciStore(cmd)
		creds, err := store.Load()
		if errors.Is(err, sci.ErrNotLoggedIn) {
			fmt.Fprintln(cmd.OutOrStdout(), "not logged in — run `traust sci login`")
			return
		}
		if err != nil {
			fatalf(1, "%v", err)
		}
		client := &sci.Client{Store: store, Creds: creds}
		whoami, whoErr := client.WhoAmI(cmd.Context())
		if sciFlags.json {
			printJSON(cmd, map[string]any{
				"sci_url": creds.SCIURL, "issuer": creds.Issuer, "client_id": creds.ClientID,
				"expires": creds.Expiry.UTC().Format(time.RFC3339), "store": store.Name(),
				"whoami": whoami,
			})
			return
		}
		fmt.Fprintf(cmd.OutOrStdout(), "sci url:  %s\nissuer:   %s\nclient:   %s\nexpires:  %s\nstorage:  %s\n",
			creds.SCIURL, creds.Issuer, creds.ClientID,
			creds.Expiry.UTC().Format(time.RFC3339), store.Name())
		if whoErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "identity lookup failed (run `traust sci login` if the credential was rejected): %v\n", whoErr)
			return
		}
		if email, ok := whoami["email"]; ok {
			fmt.Fprintf(cmd.OutOrStdout(), "identity: %v\n", email)
		} else if data, ok := whoami["user"].(map[string]any); ok {
			fmt.Fprintf(cmd.OutOrStdout(), "identity: %v\n", data["email"])
		}
	},
}

var sciInventoryCmd = &cobra.Command{
	Use:   "inventory",
	Short: "Inventory queries",
}

var sciInventoryListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the inventory you can see",
	Run: func(cmd *cobra.Command, args []string) {
		client := sciClient(cmd)
		list, err := client.ListInventory(cmd.Context())
		if err != nil {
			fatalf(1, "inventory list: %v", err)
		}
		if sciFlags.json {
			printJSON(cmd, list)
			return
		}
		renderInventoryTable(cmd.OutOrStdout(), list)
	},
}

var sciInventoryGetCmd = &cobra.Command{
	Use:   "get <inventory-id>",
	Short: "Show one inventory item",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		client := sciClient(cmd)
		item, err := client.GetInventory(cmd.Context(), args[0])
		if err != nil {
			fatalf(1, "inventory get: %v", err)
		}
		if sciFlags.json {
			printJSON(cmd, item)
			return
		}
		renderInventoryTable(cmd.OutOrStdout(), &sci.InventoryList{Items: []sci.InventoryItem{*item}, Total: 1})
	},
}

var sciFindingsCmd = &cobra.Command{
	Use:   "findings",
	Short: "Findings queries",
}

var sciFindingsListCmd = &cobra.Command{
	Use:   "list <inventory-id>",
	Short: "List the findings for one inventory item",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		client := sciClient(cmd)
		findings, err := client.ListFindings(cmd.Context(), args[0])
		if err != nil {
			fatalf(1, "findings list: %v", err)
		}
		if sciFlags.json {
			printJSON(cmd, findings)
			return
		}
		renderFindingsTable(cmd.OutOrStdout(), findings)
	},
}

func sciStore(cmd *cobra.Command) sci.Store {
	workspace := workspaceFlag
	if workspace == "" {
		ws, err := bootstrap.DefaultWorkspace()
		if err != nil {
			fatalf(1, "resolving the workspace: %v", err)
		}
		workspace = ws
	}
	return sci.OpenStore(workspace)
}

func sciURL(cmd *cobra.Command) string {
	if sciFlags.url != "" {
		return sciFlags.url
	}
	if value := os.Getenv("SCI_API_URL"); value != "" {
		return value
	}
	if creds, err := sciStore(cmd).Load(); err == nil {
		return creds.SCIURL
	}
	fatalf(1, "no SCI URL — pass --url or set SCI_API_URL")
	return ""
}

func sciIssuer(cmd *cobra.Command) string {
	if sciFlags.issuer != "" {
		return sciFlags.issuer
	}
	if value := os.Getenv("SCI_ISSUER_URL"); value != "" {
		return value
	}
	if creds, err := sciStore(cmd).Load(); err == nil && creds.Issuer != "" {
		return creds.Issuer
	}
	return ""
}

func sciClient(cmd *cobra.Command) *sci.Client {
	store := sciStore(cmd)
	creds, err := store.Load()
	if errors.Is(err, sci.ErrNotLoggedIn) {
		fatalf(1, "not logged in to SCI — run `traust sci login` first")
	}
	if err != nil {
		fatalf(1, "loading the credential: %v", err)
	}
	url := sciURL(cmd)
	if url != creds.SCIURL {
		creds.SCIURL = url
	}
	return &sci.Client{Store: store, Creds: creds}
}

func renderInventoryTable(out io.Writer, list *sci.InventoryList) {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tREPOSITORY\tSOURCE\tSTATUS\tLAST SEEN")
	for _, item := range list.Items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", shortID(item.ID), item.RepoURL, item.Source, item.Status, item.LastSeenAt)
	}
	_ = w.Flush()
	fmt.Fprintf(out, "%d item(s)\n", list.Total)
}

func renderFindingsTable(out io.Writer, list *sci.FindingsList) {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSEVERITY\tBASIS\tVALIDITY\tTITLE")
	for _, finding := range list.Findings {
		validity := ""
		if finding.Disposition != nil {
			validity = finding.Disposition.Validity
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", shortID(finding.ID), findingSeverity(finding), findingSeverityBasis(finding), validity, finding.Title)
	}
	_ = w.Flush()
	fmt.Fprintf(out, "%d finding(s)\n", list.Total)
}

// findingSeverity is core's effective severity as served; absent reads
// unrated. Never the scanner's word, never computed here.
func findingSeverity(finding sci.Finding) string {
	if finding.EffectiveSeverity == nil || *finding.EffectiveSeverity == "" {
		return "unrated"
	}
	return *finding.EffectiveSeverity
}

// findingSeverityBasis is core's basis in a narrow form: the basis, the
// score the finding counts at, and who stated it (a vendor's publisher
// name, else the selected source), e.g. `authority 7.5 · nist`. Only what
// core stated is shown; `-` when it sent no basis.
func findingSeverityBasis(finding sci.Finding) string {
	cvss := finding.CvssSeverity
	if cvss == nil || cvss.Basis == "" {
		return "-"
	}
	basis := cvss.Basis
	if cvss.Score != nil && *cvss.Score != "" {
		basis += " " + *cvss.Score
	}
	who := ""
	switch {
	case cvss.Selected != nil && cvss.Selected.Publisher != nil && cvss.Selected.Publisher.Name != "":
		who = cvss.Selected.Publisher.Name
	case cvss.Selected != nil && cvss.Selected.Source != "":
		who = cvss.Selected.Source
	case cvss.Source != nil:
		who = *cvss.Source
	}
	if who != "" && who != cvss.Basis {
		basis += " · " + who
	}
	return basis
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func init() {
	sciCmd.PersistentFlags().StringVar(&sciFlags.url, "url", "", "SCI API base URL (or SCI_API_URL)")
	sciCmd.PersistentFlags().BoolVar(&sciFlags.json, "json", false, "output JSON instead of a table")

	sciLoginCmd.Flags().StringVar(&sciFlags.issuer, "issuer", "", "OIDC issuer URL (or SCI_ISSUER_URL); the console's issuer")
	sciLoginCmd.Flags().StringVar(&sciFlags.clientID, "client-id", "sci-cli", "OIDC client ID registered for the CLI")
	sciLoginCmd.Flags().StringVar(&sciFlags.listen, "listen", "", "loopback listen address for the PKCE callback (default 127.0.0.1:8976)")
	sciLoginCmd.Flags().StringVar(&sciFlags.flow, "flow", "auto", "login flow: auto, device, pkce (auto picks device when the issuer advertises it)")

	sciInventoryCmd.AddCommand(sciInventoryListCmd, sciInventoryGetCmd)
	sciFindingsCmd.AddCommand(sciFindingsListCmd)
	sciCmd.AddCommand(sciLoginCmd, sciLogoutCmd, sciStatusCmd, sciInventoryCmd, sciFindingsCmd)
	rootCmd.AddCommand(sciCmd)

	_ = lipgloss.NewStyle // keep lipgloss import if later styled
}
