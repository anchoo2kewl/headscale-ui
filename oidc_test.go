package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeIdP serves discovery, token and userinfo for a synthetic account.
func fakeIdP(t *testing.T, email string, verified bool) *httptest.Server {
	return fakeIdPWith(t, email, verified, "", nil)
}

// fakeIdPWith also returns a picture claim, and lets a test change the discovery document.
func fakeIdPWith(t *testing.T, email string, verified bool, picture string, discovery func(map[string]string)) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/o/.well-known/openid-configuration":
			d := map[string]string{"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint": srv.URL + "/token", "userinfo_endpoint": srv.URL + "/userinfo"}
			if discovery != nil {
				discovery(d)
			}
			json.NewEncoder(w).Encode(d)
		case "/token":
			user, pass, _ := r.BasicAuth()
			if user != "ui" || pass != "synthetic-secret" || r.FormValue("code") != "good-code" || r.FormValue("code_verifier") == "" {
				http.Error(w, "bad", 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": "at"})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer at" {
				http.Error(w, "bad", 401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"email": email, "email_verified": verified, "picture": picture})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func ssoHandler(t *testing.T, idp *httptest.Server) *loginHandler {
	h, err := newLogin(testDashboard(t, `{"nodes":[]}`, 200), "", nil, "https://dashboard.example.com/ui/")
	if err != nil {
		t.Fatal(err)
	}
	h.oidc, err = newOIDC(idp.URL+"/o/", "ui", []byte("synthetic-secret"), "example.com", "https://dashboard.example.com/ui/", h.prefix)
	if err != nil {
		t.Fatal(err)
	}
	h.oidc.client = idp.Client()
	return h
}

func serve(h http.Handler, method, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func ssoLogin(t *testing.T, h *loginHandler, code string) *httptest.ResponseRecorder {
	w := serve(h, "GET", "/login/sso")
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != 303 || loc.Query().Get("code_challenge_method") != "S256" || loc.Query().Get("redirect_uri") != "https://dashboard.example.com/ui/login/callback" {
		t.Fatalf("bad authorize redirect %d %s", w.Code, loc)
	}
	state := w.Result().Cookies()[0]
	return serve(h, "GET", "/login/callback?code="+code+"&state="+url.QueryEscape(loc.Query().Get("state")), state)
}

func TestOIDCLoginCreatesSession(t *testing.T) {
	h := ssoHandler(t, fakeIdP(t, "Alice@Example.com", true))
	if w := serve(h, "GET", "/login"); w.Code != 200 || strings.Contains(w.Body.String(), `type="password"`) || !strings.Contains(w.Body.String(), "/ui/login/sso") {
		t.Fatal("SSO mode must show only the SSO button")
	}
	if w := serve(h, "POST", "/login"); w.Code != 403 {
		t.Fatal("password login must be disabled in SSO mode")
	}
	w := ssoLogin(t, h, "good-code")
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			session = c
		}
	}
	if w.Code != 200 || session == nil || session.SameSite != http.SameSiteStrictMode || !session.Secure {
		t.Fatalf("callback did not create a strict session: %d", w.Code)
	}
	if w := serve(h, "GET", "/", session); w.Code != 200 {
		t.Fatal("session did not open the dashboard")
	}
}

func TestOIDCRejectsWrongDomainUnverifiedAndBadState(t *testing.T) {
	for name, idp := range map[string]*httptest.Server{
		"other domain": fakeIdP(t, "mallory@example.com.evil.test", true),
		"unverified":   fakeIdP(t, "bob@example.com", false),
		"double at":    fakeIdP(t, "mallory@evil.test@example.com", true),
		"empty local":  fakeIdP(t, "@example.com", true),
	} {
		if w := ssoLogin(t, ssoHandler(t, idp), "good-code"); w.Code != 401 || len(w.Result().Cookies()) > 1 {
			t.Errorf("%s: expected rejection, got %d", name, w.Code)
		}
	}
	h := ssoHandler(t, fakeIdP(t, "alice@example.com", true))
	if w := serve(h, "GET", "/login/callback?code=good-code&state=forged"); w.Code != 401 {
		t.Error("callback without matching state cookie must fail")
	}
	if w := ssoLogin(t, h, "bad-code"); w.Code != 401 {
		t.Error("failed code exchange must not log in")
	}
}

func TestAllowedPictureAndDashboardHeader(t *testing.T) {
	const base = "https://hub.example.com/avatars/"
	good := base + strings.Repeat("a", 64) + ".png"
	for claim, want := range map[string]string{good: good, "https://evil.example/a.png": "", base + "../a.png": "", good + "?x": "", "": ""} {
		if got := allowedPicture(claim, base); got != want {
			t.Errorf("allowedPicture(%q) = %q, want %q", claim, got, want)
		}
	}
	if allowedPicture(good, "") != "" {
		t.Error("no base must show no picture")
	}
	// The signed-in person's picture and email reach the page, and the CSP
	// allows images only from the picture origin.
	h, _ := newLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := viewerFrom(r)
		if !ok || v.email != "ada@example.com" || v.picture != good {
			t.Errorf("viewer = %+v %v", v, ok)
		}
		w.WriteHeader(204)
	}), "admin", []byte("synthetic"), "https://dashboard.example.com/")
	token := "picture-session"
	h.sessions[sha256.Sum256([]byte(token))] = session{until: time.Now().Add(time.Hour), email: "ada@example.com", picture: good}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("session with picture: %d", w.Code)
	}
}

func TestAllowedPictureBoundaries(t *testing.T) {
	const base = "https://hub.example.com/avatars/"
	good := base + strings.Repeat("a", 64) + ".png"
	for _, c := range []struct {
		claim, base string
		ok          bool
	}{
		{good, base, true},
		{base + "jen..png", base, true}, // dots inside a name are fine
		{"https://HUB.example.com/avatars/a.png", base, true},
		{"https://hub.example.com.evil.example/a.png", "https://hub.example.com", false},
		{"https://hub.example.com@evil.example/avatars/a.png", base, false},
		{"https://user@hub.example.com/avatars/a.png", base, false},
		{base + "a/b.png", base, false},
		{base + "%2e%2e/secret.png", base, false},
		{base + "..", base, false},
		{base + ".\t./secret.png", base, false},
		{base + "a.png\n", base, false},
		{base, base, false},
		{base + "a.png?x=1", base, false},
		{base + "a.png#x", base, false},
		{"http://hub.example.com/avatars/a.png", base, false},
		{"https://hub.example.com/avatars-other/a.png", "https://hub.example.com/avatars", false},
		{good, "", false},
		{good, "http://hub.example.com/avatars/", false},
	} {
		if got := allowedPicture(c.claim, c.base) != ""; got != c.ok {
			t.Errorf("allowedPicture(%q, %q) = %v, want %v", c.claim, c.base, got, c.ok)
		}
	}
}

func TestOIDCSafeMethodsAndDiscovery(t *testing.T) {
	h := ssoHandler(t, fakeIdP(t, "alice@example.com", true))
	for _, path := range []string{"/login/sso", "/login/callback?code=good-code&state=x"} {
		if w := serve(h, "HEAD", path); w.Code != 405 {
			t.Errorf("HEAD %s: got %d, want 405", path, w.Code)
		}
	}
	plain := ssoHandler(t, fakeIdPWith(t, "alice@example.com", true, "", func(d map[string]string) {
		d["token_endpoint"] = strings.Replace(d["token_endpoint"], "https://", "http://", 1)
	}))
	if w := serve(plain, "GET", "/login/sso"); w.Code != 503 {
		t.Errorf("an http token endpoint was accepted: %d", w.Code)
	}
	query := ssoHandler(t, fakeIdPWith(t, "alice@example.com", true, "", func(d map[string]string) {
		d["authorization_endpoint"] += "?tenant=a"
	}))
	loc, _ := url.Parse(serve(query, "GET", "/login/sso").Header().Get("Location"))
	if loc.Query().Get("tenant") != "a" || loc.Query().Get("state") == "" || strings.Count(loc.String(), "?") != 1 {
		t.Errorf("authorize query was not merged: %s", loc)
	}
	if _, err := newOIDC("https://idp.example.com/", "ui", []byte("s"), "example.com", "://bad", "/"); err == nil {
		t.Error("an invalid PUBLIC_URL was accepted")
	}
}

func TestPictureOriginAndDashboardShowsPicture(t *testing.T) {
	for base, ok := range map[string]bool{
		"https://hub.example.com/avatars/":      true,
		"https://hub.example.com/avatars":       false,
		"http://hub.example.com/avatars/":       false,
		"https://u@hub.example.com/avatars/":    false,
		"https://hub.example.com/avatars/?x=1":  false,
		"https://hub.example.com/avatars/#frag": false,
	} {
		if _, got := pictureOrigin(base); got != ok {
			t.Errorf("pictureOrigin(%q) = %v, want %v", base, got, ok)
		}
	}
	const base = "https://hub.example.com/avatars/"
	pic := base + strings.Repeat("b", 64) + ".png"
	d := testDashboard(t, `{"nodes":[]}`, 200)
	d.pictureOrigin = "https://hub.example.com"
	h, err := newLogin(d, "", nil, "https://dashboard.example.com/ui/")
	if err != nil {
		t.Fatal(err)
	}
	idp := fakeIdPWith(t, "ada@example.com", true, pic, nil)
	h.oidc, err = newOIDC(idp.URL+"/o/", "ui", []byte("synthetic-secret"), "example.com", "https://dashboard.example.com/ui/", h.prefix)
	if err != nil {
		t.Fatal(err)
	}
	h.oidc.client, h.oidc.pictureBase = idp.Client(), base
	var session *http.Cookie
	for _, c := range ssoLogin(t, h, "good-code").Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			session = c
		}
	}
	w := serve(h, "GET", "/", session)
	if !strings.Contains(w.Body.String(), `<img src="`+pic+`"`) || !strings.Contains(w.Body.String(), "ada@example.com") {
		t.Fatal("the dashboard header does not show the SSO picture and email")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src https://hub.example.com") {
		t.Fatalf("CSP does not allow the picture origin: %s", w.Header().Get("Content-Security-Policy"))
	}
}
