package sci

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Discovery is the subset of the issuer's OIDC discovery document the login
// flows need.
type Discovery struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
}

// Discover fetches the issuer's discovery document.
func Discover(ctx context.Context, client *http.Client, issuer string) (*Discovery, error) {
	endpoint := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching OIDC discovery from %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("OIDC discovery from %s: status %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc Discovery
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decoding OIDC discovery: %w", err)
	}
	if doc.Issuer == "" || doc.TokenEndpoint == "" || doc.AuthorizationEndpoint == "" {
		return nil, fmt.Errorf("OIDC discovery at %s is missing issuer, authorization_endpoint or token_endpoint", endpoint)
	}
	return &doc, nil
}

// Flow selects the login flow.
type Flow string

const (
	FlowAuto   Flow = "auto"
	FlowDevice Flow = "device"
	FlowPKCE   Flow = "pkce"
)

// LoginOptions parameterizes a login.
type LoginOptions struct {
	SCIURL   string
	Issuer   string
	ClientID string
	// Scope defaults to defaultScopes when empty.
	Scope string
	Flow  Flow
	// ListenAddr is the loopback address for the PKCE callback
	// ("127.0.0.1:8976"). Fixed ports are deliberate: Dex does not support
	// port-agnostic loopback redirect URIs; Keycloak does.
	ListenAddr string
	HTTPClient *http.Client
	// OpenBrowser is invoked with the authorization URL in the PKCE flow.
	// When nil, the platform opener is used. Tests inject a capture.
	OpenBrowser func(string) error
	// Out receives the human-facing prompts (verification URL and code).
	Out io.Writer
	// PollInterval overrides the device-flow polling interval (tests).
	PollInterval time.Duration
	// RegisterSession controls whether the freshly minted token is
	// exchanged with the SCI API for a server-side session (default true).
	// Disable only for unit tests that assert on the token itself.
	RegisterSession *bool
}

func (o *LoginOptions) httpClient() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (o *LoginOptions) scope() string {
	if o.Scope != "" {
		return o.Scope
	}
	return defaultScopes
}

func (o *LoginOptions) listenAddr() string {
	if o.ListenAddr != "" {
		return o.ListenAddr
	}
	return "127.0.0.1:8976"
}

// Login runs the selected flow and returns the credential. After a
// successful login the fresh ID token is registered with the SCI API
// (idempotent server-side), so the bearer path admits it immediately.
func Login(ctx context.Context, opts LoginOptions) (*Credentials, error) {
	client := opts.httpClient()
	disco, err := Discover(ctx, client, opts.Issuer)
	if err != nil {
		return nil, err
	}
	flow := opts.Flow
	if flow == "" || flow == FlowAuto {
		if disco.DeviceAuthorizationEndpoint != "" {
			flow = FlowDevice
		} else {
			flow = FlowPKCE
		}
	}

	var creds *Credentials
	switch flow {
	case FlowDevice:
		if disco.DeviceAuthorizationEndpoint == "" {
			return nil, fmt.Errorf("the issuer does not advertise device_authorization_endpoint — retry with --flow=pkce")
		}
		creds, err = deviceLogin(ctx, client, disco, opts)
	case FlowPKCE:
		creds, err = pkceLogin(ctx, client, disco, opts)
	default:
		return nil, fmt.Errorf("unknown flow %q (auto, device, pkce)", opts.Flow)
	}
	if err != nil {
		return nil, err
	}

	creds.SCIURL = opts.SCIURL
	creds.Issuer = opts.Issuer
	creds.ClientID = opts.ClientID
	creds.Scope = opts.scope()
	register := true
	if opts.RegisterSession != nil {
		register = *opts.RegisterSession
	}
	if register {
		if err := RegisterSession(ctx, client, creds.SCIURL, creds.AccessToken); err != nil {
			return nil, fmt.Errorf("login succeeded but session registration with SCI failed: %w", err)
		}
	}
	return creds, nil
}

func deviceLogin(ctx context.Context, client *http.Client, disco *Discovery, opts LoginOptions) (*Credentials, error) {
	form := url.Values{"client_id": {opts.ClientID}, "scope": {opts.scope()}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disco.DeviceAuthorizationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device authorization request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("device authorization: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var device struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&device); err != nil {
		return nil, fmt.Errorf("decoding device authorization response: %w", err)
	}
	if device.DeviceCode == "" || device.UserCode == "" || device.VerificationURI == "" {
		return nil, errors.New("device authorization response is missing device_code, user_code or verification_uri")
	}

	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	fmt.Fprintf(out, "Open %s and enter code %s\n", device.VerificationURI, device.UserCode)
	fmt.Fprintln(out, "Waiting for authorization…")

	interval := time.Duration(device.Interval) * time.Second
	if opts.PollInterval > 0 {
		interval = opts.PollInterval
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	timeout := time.Duration(device.ExpiresIn) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for {
		if time.Now().After(deadline) {
			return nil, errors.New("device authorization expired before it was completed")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		tokens, err := pollDeviceToken(ctx, client, disco.TokenEndpoint, opts.ClientID, device.DeviceCode)
		if err == nil {
			return tokens, nil
		}
		var oauthErr *oauthError
		if errors.As(err, &oauthErr) {
			switch oauthErr.Code {
			case "authorization_pending":
				continue
			case "slow_down":
				interval += 5 * time.Second
				continue
			default:
				return nil, fmt.Errorf("device authorization: %s", oauthErr.Code)
			}
		}
		return nil, err
	}
}

type oauthError struct{ Code string }

func (e *oauthError) Error() string { return e.Code }

func pollDeviceToken(ctx context.Context, client *http.Client, tokenEndpoint, clientID, deviceCode string) (*Credentials, error) {
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}
	return exchangeToken(ctx, client, tokenEndpoint, form)
}

func pkceLogin(ctx context.Context, client *http.Client, disco *Discovery, opts LoginOptions) (*Credentials, error) {
	verifier, err := randomURLString(32)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state, err := randomURLString(16)
	if err != nil {
		return nil, err
	}

	listenAddr := opts.listenAddr()
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listening on %s for the PKCE callback (try --listen): %w", listenAddr, err)
	}
	redirectURI := "http://" + listener.Addr().String() + "/callback"

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if q.Get("state") != state {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintln(w, "state mismatch — refusing the callback")
			errCh <- errors.New("PKCE callback state mismatch")
			return
		}
		code := q.Get("code")
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintln(w, "missing code")
			errCh <- errors.New("PKCE callback missing code")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintln(w, "<html><body><h1>Signed in to SCI</h1><p>You can close this tab and return to the terminal.</p></body></html>")
		codeCh <- code
	})}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer func() {
		_ = server.Shutdown(shutdownCtx)
		cancel()
	}()

	authURL, err := url.Parse(disco.AuthorizationEndpoint)
	if err != nil {
		return nil, fmt.Errorf("authorization_endpoint %q: %w", disco.AuthorizationEndpoint, err)
	}
	query := authURL.Query()
	query.Set("response_type", "code")
	query.Set("client_id", opts.ClientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("scope", opts.scope())
	query.Set("state", state)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	authURL.RawQuery = query.Encode()

	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	opener := opts.OpenBrowser
	if opener == nil {
		opener = openBrowser
	}
	if err := opener(authURL.String()); err != nil {
		fmt.Fprintf(out, "Open this URL to sign in:\n%s\n", authURL.String())
	} else {
		fmt.Fprintf(out, "A browser window was opened for sign-in. If it did not open, visit:\n%s\n", authURL.String())
	}

	var code string
	select {
	case code = <-codeCh:
	case err := <-errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(5 * time.Minute):
		return nil, errors.New("timed out waiting for the authorization callback")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {opts.ClientID},
		"code_verifier": {verifier},
	}
	return exchangeToken(ctx, client, disco.TokenEndpoint, form)
}

func exchangeToken(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (*Credentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var tokenErr struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		if json.Unmarshal(body, &tokenErr) == nil && tokenErr.Error != "" {
			return nil, &oauthError{Code: tokenErr.Error}
		}
		return nil, fmt.Errorf("token endpoint: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var token struct {
		AccessToken      string `json:"access_token"`
		IDToken          string `json:"id_token"`
		RefreshToken     string `json:"refresh_token"`
		ExpiresIn        int    `json:"expires_in"`
		RefreshExpiresIn int    `json:"refresh_expires_in"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, fmt.Errorf("decoding token response: %w", err)
	}
	if token.IDToken == "" {
		return nil, errors.New("token response did not include an id_token")
	}
	creds := &Credentials{
		AccessToken:  token.IDToken,
		RefreshToken: token.RefreshToken,
		Scope:        "",
	}
	if token.ExpiresIn > 0 {
		creds.Expiry = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	} else {
		creds.Expiry = time.Now().Add(time.Hour)
	}
	return creds, nil
}

// Refresh renews the access token using the stored refresh token. The
// rotated refresh token (when the issuer provides one) replaces the old
// one; otherwise the stored one is kept.
func Refresh(ctx context.Context, client *http.Client, creds *Credentials) (*Credentials, error) {
	if creds.RefreshToken == "" {
		return nil, errors.New("no refresh token stored — run `traust sci login` again")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	disco, err := Discover(ctx, client, creds.Issuer)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {creds.RefreshToken},
		"client_id":     {creds.ClientID},
	}
	fresh, err := exchangeToken(ctx, client, disco.TokenEndpoint, form)
	if err != nil {
		return nil, fmt.Errorf("refreshing the token: %w", err)
	}
	fresh.Issuer = creds.Issuer
	fresh.ClientID = creds.ClientID
	fresh.SCIURL = creds.SCIURL
	fresh.Scope = creds.Scope
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = creds.RefreshToken
	}
	return fresh, nil
}

// RegisterSession exchanges the fresh ID token for a server-side session
// with the SCI API. The registration is idempotent.
func RegisterSession(ctx context.Context, client *http.Client, sciURL, idToken string) error {
	endpoint := strings.TrimRight(sciURL, "/") + "/api/v1/auth/session"
	body, err := json.Marshal(map[string]string{"id_token": idToken})
	if err != nil {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("registering the session with SCI: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("session registration: status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

// Logout revokes the server-side session (the bearer credential's hash is
// matched) and is best-effort: local cleanup happens regardless.
func Logout(ctx context.Context, client *http.Client, creds *Credentials) error {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint := strings.TrimRight(creds.SCIURL, "/") + "/auth/logout"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+creds.AccessToken)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("revoking the session at SCI: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("logout: status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func randomURLString(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.Stdin = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}
