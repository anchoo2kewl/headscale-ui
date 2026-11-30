package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const oidcStateCookie = "headscale_ui_oidc"

// oidcLogin signs people in with an OpenID Connect provider (authorization code + PKCE).
// The code is exchanged server-side over TLS with the client secret and the identity is
// read from the userinfo endpoint, so no ID-token signature handling is needed.
type oidcLogin struct {
	issuer, clientID, clientSecret, domain, redirect string
	client                                           *http.Client
	once                                             sync.Mutex
	authURL, tokenURL, userinfoURL                   string
	// pictureBase is the https URL prefix a picture claim must start with to be shown.
	pictureBase string
}

// pictureOrigin validates HEADSCALE_UI_OIDC_PICTURE_BASE (an https folder URL
// ending in "/", without user, query or fragment) and returns its origin for the CSP.
func pictureOrigin(base string) (string, bool) {
	b, err := url.Parse(base)
	if err != nil || b.Scheme != "https" || b.Host == "" || b.User != nil || b.RawQuery != "" || b.ForceQuery || b.Fragment != "" || !strings.HasSuffix(b.Path, "/") {
		return "", false
	}
	return "https://" + b.Host, true
}

// allowedPicture returns claim when it is one file directly under base, such
// as https://hub.example.com/avatars/<name>.png, else "". Both are parsed:
// same https host, no user info, query or fragment, and one plain path
// segment, so look-alike hosts, @-tricks, control characters and encoded
// "../" cannot point the picture anywhere else.
func allowedPicture(claim, base string) string {
	if _, ok := pictureOrigin(base); !ok {
		return ""
	}
	b, _ := url.Parse(base)
	for _, r := range claim {
		if r <= ' ' || r == 0x7f {
			return ""
		}
	}
	c, err := url.Parse(claim)
	if err != nil || c.Scheme != "https" || !strings.EqualFold(c.Host, b.Host) || c.User != nil ||
		c.RawQuery != "" || c.ForceQuery || c.Fragment != "" || c.RawPath != "" {
		return ""
	}
	name, ok := strings.CutPrefix(c.Path, b.Path)
	if !ok || name == "" || name == "." || name == ".." {
		return ""
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return ""
		}
	}
	return claim
}

func newOIDC(issuer, clientID string, secret []byte, domain, publicURL, prefix string) (*oidcLogin, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || clientID == "" || len(secret) == 0 {
		return nil, errors.New("OIDC requires an https issuer, a client ID and a client secret file")
	}
	if domain == "" || strings.ContainsAny(domain, "@/ ") {
		return nil, errors.New("OIDC requires HEADSCALE_UI_OIDC_ALLOWED_DOMAIN, for example example.com")
	}
	pu, err := url.Parse(publicURL)
	if err != nil || pu.Host == "" {
		return nil, errors.New("OIDC requires a valid PUBLIC_URL")
	}
	return &oidcLogin{issuer: strings.TrimRight(issuer, "/") + "/", clientID: clientID, clientSecret: string(secret),
		domain: strings.ToLower(domain), redirect: pu.Scheme + "://" + pu.Host + prefix + "login/callback",
		client: &http.Client{Timeout: 10 * time.Second}}, nil
}

// discover loads provider endpoints on first use, so the dashboard starts while the IdP is down.
func (o *oidcLogin) discover() error {
	o.once.Lock()
	defer o.once.Unlock()
	if o.tokenURL != "" {
		return nil
	}
	var d struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserinfoEndpoint      string `json:"userinfo_endpoint"`
	}
	if err := o.getJSON(o.issuer+".well-known/openid-configuration", "", &d); err != nil {
		return err
	}
	// Every endpoint must be https: the token call sends the client secret and the userinfo call the access token.
	for _, e := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.UserinfoEndpoint} {
		if u, err := url.Parse(e); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return errors.New("OIDC discovery returned a missing or non-https endpoint")
		}
	}
	o.authURL, o.tokenURL, o.userinfoURL = d.AuthorizationEndpoint, d.TokenEndpoint, d.UserinfoEndpoint
	return nil
}

func (o *oidcLogin) getJSON(endpoint, bearer string, v any) error {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return o.do(req, v)
}

func (o *oidcLogin) do(req *http.Request, v any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("OIDC provider returned " + resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// start redirects the browser to the provider with state and a PKCE challenge kept in a short cookie.
func (h *loginHandler) oidcStart(w http.ResponseWriter, r *http.Request) {
	o := h.oidc
	if err := o.discover(); err != nil {
		http.Error(w, "Single sign-on is unavailable", http.StatusServiceUnavailable)
		return
	}
	state, err1 := randomToken()
	verifier, err2 := randomToken()
	if err1 != nil || err2 != nil {
		http.Error(w, "Login unavailable", http.StatusServiceUnavailable)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	// SameSite=Lax: the callback is a top-level navigation from the provider.
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: state + "." + verifier, Path: h.prefix + "login/",
		MaxAge: 600, HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	q := url.Values{"response_type": {"code"}, "client_id": {o.clientID}, "redirect_uri": {o.redirect},
		"scope": {"openid email profile"}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	auth, _ := url.Parse(o.authURL) // checked in discover
	extra := auth.Query()
	for k, v := range q {
		extra[k] = v
	}
	auth.RawQuery = extra.Encode()
	http.Redirect(w, r, auth.String(), http.StatusSeeOther)
}

func (h *loginHandler) oidcCallback(w http.ResponseWriter, r *http.Request) {
	o := h.oidc
	c, err := r.Cookie(oidcStateCookie)
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: h.prefix + "login/", MaxAge: -1, HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	state, verifier, ok := "", "", false
	if err == nil {
		state, verifier, ok = strings.Cut(c.Value, ".")
	}
	got := r.URL.Query().Get("state")
	if !ok || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1 || r.URL.Query().Get("code") == "" {
		h.ssoPage(w, r, "Sign-in expired or was cancelled. Please try again.")
		return
	}
	if err := o.discover(); err != nil {
		http.Error(w, "Single sign-on is unavailable", http.StatusServiceUnavailable)
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {r.URL.Query().Get("code")},
		"redirect_uri": {o.redirect}, "code_verifier": {verifier}}
	req, err := http.NewRequest(http.MethodPost, o.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "Single sign-on is unavailable", http.StatusServiceUnavailable)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(o.clientID), url.QueryEscape(o.clientSecret))
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := o.do(req, &tok); err != nil || tok.AccessToken == "" {
		h.ssoPage(w, r, "Sign-in failed. Please try again.")
		return
	}
	var info struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Picture       string `json:"picture"`
	}
	if err := o.getJSON(o.userinfoURL, tok.AccessToken, &info); err != nil {
		h.ssoPage(w, r, "Sign-in failed. Please try again.")
		return
	}
	email := strings.ToLower(info.Email)
	local, domain, _ := strings.Cut(email, "@")
	if !info.EmailVerified || local == "" || strings.ContainsAny(local, " \t\r\n") || domain != o.domain {
		h.ssoPage(w, r, "This account is not allowed to open the dashboard.")
		return
	}
	if !h.startSession(w, r, email, allowedPicture(info.Picture, o.pictureBase)) {
		return
	}
	// The session cookie is SameSite=Strict; continue with a same-site navigation so it is sent.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = continuePage.Execute(w, h.prefix)
}

func (h *loginHandler) ssoPage(w http.ResponseWriter, r *http.Request, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if msg != "" {
		w.WriteHeader(http.StatusUnauthorized)
	}
	if r.Method == http.MethodHead {
		return
	}
	_ = ssoLoginPage.Execute(w, struct{ Prefix, Error string }{h.prefix, msg})
}

var continuePage = template.Must(template.New("continue").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={{.}}"><title>Signing in · Headscale</title></head><body><p><a href="{{.}}">Continue</a></p></body></html>`))

var ssoLoginPage = template.Must(template.New("sso").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · Headscale</title><style>:root{font-family:system-ui,sans-serif;color:#e8edf5;background:#0c111b;color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}main{width:100%;max-width:410px;padding:34px;border:1px solid #29374e;border-radius:16px;background:#111a28}small{color:#94afd2;text-transform:uppercase;letter-spacing:.12em}h1{font-size:28px;letter-spacing:-.03em;margin:14px 0}p{font-size:14px;color:#a3b0c5;line-height:1.6}a.button{display:block;text-align:center;font-weight:600;padding:12px;border-radius:8px;background:#a7c9ff;color:#10213c;margin-top:26px;text-decoration:none}a.button:focus{outline:2px solid #8bb6ff;outline-offset:2px}.error{padding:12px;border-radius:8px;background:#42242a;color:#ffd1d1}</style></head><body><main><small>Headscale / Private network</small><h1>Welcome back</h1><p>Sign in with your team account to view your machines and network status.</p>{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}<a class="button" href="{{.Prefix}}login/sso">Sign in with SSO</a></main></body></html>`))
