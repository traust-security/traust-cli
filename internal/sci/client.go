package sci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is the read-only v1 client for SCI's API. It carries the user's
// token; SCI applies the same RBAC it applies to the console. On a 401 the
// client refreshes once, re-registers the session, and retries once.
type Client struct {
	HTTP  *http.Client
	Store Store
	Creds *Credentials
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// ensureFresh refreshes the access token when it is within the margin of
// expiry, and re-registers the session with SCI afterwards.
func (c *Client) ensureFresh(ctx context.Context) error {
	if !c.Creds.expired(30 * time.Second) {
		return nil
	}
	fresh, err := Refresh(ctx, c.httpClient(), c.Creds)
	if err != nil {
		return err
	}
	if err := RegisterSession(ctx, c.httpClient(), fresh.SCIURL, fresh.AccessToken); err != nil {
		return err
	}
	if err := c.Store.Save(fresh); err != nil {
		return fmt.Errorf("saving refreshed credential: %w", err)
	}
	c.Creds = fresh
	return nil
}

// get issues a GET with bearer auth, refreshing once on 401.
func (c *Client) get(ctx context.Context, path string) ([]byte, int, error) {
	if err := c.ensureFresh(ctx); err != nil {
		return nil, 0, err
	}
	status, body, err := c.do(ctx, http.MethodGet, path)
	if err == nil && status == http.StatusUnauthorized {
		// The stored token was rejected: force one refresh and retry.
		c.Creds.Expiry = time.Now().Add(-time.Minute)
		if refreshErr := c.ensureFresh(ctx); refreshErr == nil {
			status, body, err = c.do(ctx, http.MethodGet, path)
		}
	}
	return body, status, err
}

func (c *Client) do(ctx context.Context, method, path string) (int, []byte, error) {
	url := strings.TrimRight(c.Creds.SCIURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Creds.AccessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

func decodeJSON[T any](body []byte, status int, what string) (*T, error) {
	if status == http.StatusUnauthorized {
		return nil, errors.New("unauthorized — run `traust sci login` (the stored credential was rejected)")
	}
	if status == http.StatusForbidden {
		return nil, errors.New("access denied — your console permissions do not cover this")
	}
	if status != http.StatusOK {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
			return nil, fmt.Errorf("%s: %s (status %d)", what, apiErr.Error, status)
		}
		return nil, fmt.Errorf("%s: status %d: %s", what, status, truncate(string(body), 256))
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decoding %s response: %w", what, err)
	}
	return &out, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// InventoryItem is the subset of SCI's inventory item the CLI renders.
type InventoryItem struct {
	ID                 string `json:"id"`
	RepoURL            string `json:"repo_url"`
	Source             string `json:"source"`
	Status             string `json:"status"`
	LastSeenAt         string `json:"last_seen_at"`
	LastScannedRef     string `json:"last_scanned_ref,omitempty"`
	TraustRepositoryID string `json:"traust_repository_id,omitempty"`
}

// InventoryList is the envelope of GET /api/v1/inventory.
type InventoryList struct {
	Items []InventoryItem `json:"items"`
	Total int             `json:"total"`
}

// ListInventory returns the caller-visible inventory.
func (c *Client) ListInventory(ctx context.Context) (*InventoryList, error) {
	body, status, err := c.get(ctx, "/api/v1/inventory")
	if err != nil {
		return nil, err
	}
	return decodeJSON[InventoryList](body, status, "inventory list")
}

// InventoryItemDetail fetches one inventory item.
func (c *Client) GetInventory(ctx context.Context, id string) (*InventoryItem, error) {
	body, status, err := c.get(ctx, "/api/v1/inventory/"+id)
	if err != nil {
		return nil, err
	}
	return decodeJSON[InventoryItem](body, status, "inventory item")
}

// Finding is the subset of SCI's finding the CLI renders. Severity is the
// report's severity; disposition carries the triage verdict when one
// exists.
type Finding struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description,omitempty"`
	Disposition *struct {
		Validity   string `json:"validity"`
		Resolution string `json:"resolution"`
	} `json:"disposition,omitempty"`
}

// FindingsList is the envelope of GET /api/v1/inventory/{id}/findings.
type FindingsList struct {
	Findings  []Finding `json:"findings"`
	Total     int       `json:"total"`
	Onboarded bool      `json:"onboarded"`
}

// ListFindings returns the findings for one inventory item.
func (c *Client) ListFindings(ctx context.Context, inventoryID string) (*FindingsList, error) {
	body, status, err := c.get(ctx, "/api/v1/inventory/"+inventoryID+"/findings")
	if err != nil {
		return nil, err
	}
	return decodeJSON[FindingsList](body, status, "findings list")
}

// WhoAmI reports the identity SCI sees for the stored credential.
func (c *Client) WhoAmI(ctx context.Context) (map[string]any, error) {
	if err := c.ensureFresh(ctx); err != nil {
		return nil, err
	}
	status, body, err := c.do(ctx, http.MethodGet, "/api/v1/me")
	if err != nil {
		return nil, err
	}
	out, err := decodeJSON[map[string]any](body, status, "profile")
	if err != nil {
		return nil, err
	}
	return *out, nil
}
