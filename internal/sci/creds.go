// Package sci implements the CLI's access to SCI's own API: the OAuth
// login flows (authorization-code + PKCE loopback as the universal
// primary, RFC 8628 device code auto-selected when the issuer advertises
// it), credential storage (OS keychain first, 0600 file fallback), session
// registration against the API, and the read-only v1 client (inventory,
// findings).
//
// The user authenticates once; the CLI holds a short-lived ID token plus a
// refresh token. The token carries exactly the user's console permissions —
// SCI's RBAC is transport-agnostic — so there is no scope model here and
// there must not be one: least privilege is enforced by the user's roles,
// not by the credential.
package sci

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrNotLoggedIn is returned by Load when no credential is stored.
var ErrNotLoggedIn = errors.New("not logged in to SCI — run `traust sci login`")

// Credentials is what the CLI persists for an SCI session. The refresh
// token never leaves this struct: it is stored in the OS keychain (or a
// 0600 file), never printed, and never sent to the API (SCI records only
// the ID token's hash server-side).
type Credentials struct {
	SCIURL       string    `json:"sci_url"`
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expiry       time.Time `json:"expiry"`
	Scope        string    `json:"scope,omitempty"`
}

func (c *Credentials) valid() error {
	if c.SCIURL == "" || c.Issuer == "" || c.ClientID == "" {
		return errors.New("stored credential is missing sci_url, issuer or client_id")
	}
	if c.AccessToken == "" {
		return errors.New("stored credential is missing the access token")
	}
	return nil
}

// expired reports whether the access token should be refreshed. A small
// margin avoids using a token that expires mid-request.
func (c *Credentials) expired(margin time.Duration) bool {
	return time.Now().Add(margin).After(c.Expiry)
}

func decodeCredentials(raw []byte) (*Credentials, error) {
	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, fmt.Errorf("decoding stored credential: %w", err)
	}
	if err := creds.valid(); err != nil {
		return nil, err
	}
	return &creds, nil
}

// defaultScopes is the console-equivalent scope set plus offline_access,
// which is what entitles the refresh token.
const defaultScopes = "openid profile email groups offline_access"
