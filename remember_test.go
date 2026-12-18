package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

const testRedirect = "https://code.pecheny.me/user/oauth2/telegram/callback"

func oidcServer() *server {
	return &server{
		cfg:       config{clientID: "cid", redirect: testRedirect},
		issScheme: "https", issHost: "code.pecheny.me", issPath: "/-/telegram-oauth",
		allowHost:   map[string]bool{"code.pecheny.me": true},
		rememberKey: []byte("k"),
		pendings:    map[string]pending{}, codes: map[string]grant{}, access: map[string]accessTok{},
	}
}

func authorizeReq(prompt string, ck *http.Cookie) *http.Request {
	q := url.Values{"response_type": {"code"}, "client_id": {"cid"}, "redirect_uri": {testRedirect}, "state": {"st"}}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	r := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
	if ck != nil {
		r.AddCookie(ck)
	}
	return r
}

func TestRememberedLoginSkipsTelegram(t *testing.T) {
	s := oidcServer()
	s.pendings["sid"] = pending{redirect: testRedirect, state: "st", status: "ready",
		cl: claims{Sub: "42", PreferredUsername: "alice"}, expires: time.Now().Add(time.Minute)}
	w := httptest.NewRecorder()
	s.poll(w, httptest.NewRequest("GET", "/poll?sid=sid", nil))
	ck := w.Result().Cookies()[0]
	if ck.Path != "/-/telegram-oauth/" || !ck.HttpOnly || !ck.Secure {
		t.Fatalf("cookie = %+v", ck)
	}

	w = httptest.NewRecorder()
	s.authorize(w, authorizeReq("none", ck))
	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")
	if w.Code != http.StatusFound || code == "" || loc.Query().Get("state") != "st" {
		t.Fatalf("status %d, location %s", w.Code, loc)
	}
	if s.codes[code].claims.PreferredUsername != "alice" {
		t.Fatalf("grant = %+v", s.codes[code])
	}
}

func TestForeignCookieIsIgnored(t *testing.T) {
	forger := oidcServer()
	forger.rememberKey = []byte("other")
	w := httptest.NewRecorder()
	forger.setRemember(w, claims{Sub: "42", PreferredUsername: "alice"})
	ck := w.Result().Cookies()[0]

	s := oidcServer()

	w = httptest.NewRecorder()
	s.authorize(w, authorizeReq("none", ck))
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("error") != "login_required" || len(s.codes) != 0 {
		t.Fatalf("location %s, codes %d", loc, len(s.codes))
	}
}
