// tg-oidc: a minimal OpenID Connect provider bridging Telegram Login -> Forgejo.
//
// Login uses a Telegram *deep link* (t.me/<bot>?start=<sid>) instead of the
// domain-locked Login Widget, so ONE bot serves every front-end domain
// (code.pecheny.me and the censorship alias code.pecheny.kz). Flow:
//
//	Forgejo -> /authorize (renders deep-link page, browser polls /poll)
//	  user taps link -> Telegram -> bot gets "/start <sid>" via webhook
//	  bot asks the user to confirm -> callback_query -> session ready
//	/poll sees ready -> issues auth code -> Forgejo /token -> id_token (RS256)
//
// The webhook also records each user's chat_id (JSON store), which /forgejo-hook
// uses to DM repo activity to the people involved. Pure standard library.
package main

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	kid      = "tg-oidc-1"
	loginTTL = 300 * time.Second // deep-link login session lifetime
	codeTTL  = 120 * time.Second // auth code lifetime
	tokenTTL = 3600              // access/id token lifetime (seconds)

	rememberCookie = "tgoidc_remember"
	rememberTTL    = 90 * 24 * time.Hour
)

type config struct {
	issuer, botToken, botUser        string
	clientID, clientSecret, redirect string
	keyPath, emailDomain, listenAddr string
	webhookSecret, storePath         string
	forgejoSecret                    string // shared secret for /forgejo-hook
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("missing required env %s", k)
	}
	return v
}

type claims struct {
	Sub               string `json:"sub"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	Picture           string `json:"picture,omitempty"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
}

// pending is one in-flight deep-link login, keyed by sid (also the /start arg).
type pending struct {
	redirect, state, nonce string
	host, code             string // front-end host + human match code
	status                 string // waiting -> confirm -> ready
	cl                     claims // filled once the Telegram user is known
	tgID, chatID, msgID    int64
	issued                 string // auth code, minted once when ready
	expires                time.Time
}
type grant struct {
	claims   claims
	nonce    string
	redirect string
	expires  time.Time
}

// remembered is the signed payload of the remember-me cookie.
type remembered struct {
	Claims claims `json:"c"`
	Exp    int64  `json:"exp"`
}
type accessTok struct {
	claims  claims
	expires time.Time
}

type server struct {
	cfg  config
	priv *rsa.PrivateKey
	jwks []byte

	issScheme, issHost, issPath string
	allowHost                   map[string]bool // hosts allowed as redirect_uri host
	rememberKey                 []byte
	store                       *userStore

	mu       sync.Mutex
	pendings map[string]pending
	codes    map[string]grant
	access   map[string]accessTok
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// canonRedirect normalizes a redirect_uri to the issuer host so the .me and .kz
// variants of the same callback compare equal.
func (s *server) canonRedirect(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Scheme, u.Host = s.issScheme, s.issHost
	return u.String()
}

func (s *server) mac(body []byte) []byte {
	m := hmac.New(sha256.New, s.rememberKey)
	m.Write(body)
	return m.Sum(nil)
}

// setRemember lets a browser that finished a Telegram login skip the next one.
func (s *server) setRemember(w http.ResponseWriter, c claims) {
	body, _ := json.Marshal(remembered{Claims: c, Exp: time.Now().Add(rememberTTL).Unix()})
	http.SetCookie(w, &http.Cookie{
		Name: rememberCookie, Value: b64u(body) + "." + b64u(s.mac(body)),
		Path: s.issPath + "/", MaxAge: int(rememberTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *server) rememberedClaims(r *http.Request) (claims, bool) {
	ck, err := r.Cookie(rememberCookie)
	if err != nil {
		return claims{}, false
	}
	p, sig, _ := strings.Cut(ck.Value, ".")
	body, err1 := base64.RawURLEncoding.DecodeString(p)
	mac, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, s.mac(body)) {
		return claims{}, false
	}
	var v remembered
	if json.Unmarshal(body, &v) != nil || v.Exp < time.Now().Unix() {
		return claims{}, false
	}
	return v.Claims, true
}

// issueCode mints an auth code; the caller holds s.mu.
func (s *server) issueCode(c claims, nonce, redirect string) string {
	code := randTok(24)
	s.codes[code] = grant{claims: c, nonce: nonce, redirect: redirect, expires: time.Now().Add(codeTTL)}
	s.gc()
	return code
}

func callbackURL(redirect string, v url.Values) string { return redirect + "?" + v.Encode() }

func loadOrCreateKey(path string) *rsa.PrivateKey {
	if data, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(data)
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			log.Fatalf("parse key: %v", err)
		}
		return k.(*rsa.PrivateKey)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("gen key: %v", err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(rk)
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		log.Fatalf("write key: %v", err)
	}
	return rk
}

func buildJWKS(pub *rsa.PublicKey) []byte {
	e := big.NewInt(int64(pub.E)).Bytes()
	j := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": b64u(pub.N.Bytes()), "e": b64u(e),
	}}}
	out, _ := json.Marshal(j)
	return out
}

func (s *server) signJWT(payload map[string]any) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	pl, _ := json.Marshal(payload)
	signing := b64u(hdr) + "." + b64u(pl)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.priv, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64u(sig), nil
}

func (s *server) gc() {
	now := time.Now()
	for k, v := range s.codes {
		if v.expires.Before(now) {
			delete(s.codes, k)
		}
	}
	for k, v := range s.access {
		if v.expires.Before(now) {
			delete(s.access, k)
		}
	}
	for k, v := range s.pendings {
		if v.expires.Before(now) {
			delete(s.pendings, k)
		}
	}
}

func randTok(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// randCode returns a short, unambiguous match code shown to the user.
func randCode() string {
	b := make([]byte, 3)
	rand.Read(b)
	return strings.ToUpper(fmt.Sprintf("%02x%02x%02x", b[0], b[1], b[2]))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// --- persistent user store (Telegram id -> chat_id), for notifications ---

type userRec struct {
	TgID     int64  `json:"tg_id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	ChatID   int64  `json:"chat_id"`
	Updated  int64  `json:"updated"`
}
type userStore struct {
	mu   sync.Mutex
	path string
	m    map[string]userRec
}

func openStore(path string) *userStore {
	st := &userStore{path: path, m: map[string]userRec{}}
	if data, err := os.ReadFile(path); err == nil {
		json.Unmarshal(data, &st.m)
	}
	return st
}
func (st *userStore) upsert(r userRec) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.m[strconv.FormatInt(r.TgID, 10)] = r
	data, _ := json.MarshalIndent(st.m, "", "  ")
	tmp := st.path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		os.Rename(tmp, st.path)
	}
}
func (st *userStore) count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.m)
}

// byUsername resolves a Forgejo login to a stored user. Forgejo derives the
// login from the id_token's preferred_username, i.e. the Telegram @username,
// so the two match; compare case-insensitively since Forgejo lowercases.
func (st *userStore) byUsername(name string) (userRec, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, r := range st.m {
		if strings.EqualFold(r.Username, name) {
			return r, true
		}
	}
	return userRec{}, false
}

// --- Telegram Bot API helper ---

var tgClient = &http.Client{Timeout: 10 * time.Second}

func (s *server) tg(method string, params map[string]any) (json.RawMessage, error) {
	body, _ := json.Marshal(params)
	req, _ := http.NewRequest("POST", "https://api.telegram.org/bot"+s.cfg.botToken+"/"+method, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := tgClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	json.NewDecoder(resp.Body).Decode(&r)
	if !r.OK {
		return nil, fmt.Errorf("telegram %s: %s", method, r.Description)
	}
	return r.Result, nil
}

type tgUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}
type tgMessage struct {
	MessageID int64  `json:"message_id"`
	From      tgUser `json:"from"`
	Chat      struct {
		ID int64 `json:"id"`
	} `json:"chat"`
	Text string `json:"text"`
}
type tgCallback struct {
	ID      string    `json:"id"`
	From    tgUser    `json:"from"`
	Data    string    `json:"data"`
	Message tgMessage `json:"message"`
}
type tgUpdate struct {
	Message       *tgMessage  `json:"message"`
	CallbackQuery *tgCallback `json:"callback_query"`
}

// --- OIDC endpoints ---

func (s *server) discovery(w http.ResponseWriter, r *http.Request) {
	iss := s.cfg.issuer
	writeJSON(w, 200, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"userinfo_endpoint":                     iss + "/userinfo",
		"jwks_uri":                              iss + "/jwks.json",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"claims_supported":                      []string{"sub", "name", "preferred_username", "picture", "email"},
	})
}

func (s *server) jwksHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(s.jwks)
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "bot": s.cfg.botToken != "", "users": s.store.count()})
}

var loginTmpl = template.Must(template.New("l").Parse(`<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Sign in with Telegram</title>
<style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;
min-height:100vh;margin:0;background:#0e1116;color:#e6edf3}.card{text-align:center;padding:2rem;max-width:22rem}
a.btn{display:inline-block;background:#54a9eb;color:#fff;text-decoration:none;
padding:.7rem 1.4rem;border-radius:.6rem;font-weight:600;margin:1rem 0}
code{background:#1c2330;padding:.15rem .4rem;border-radius:.3rem;font-size:1.1em}
#status{opacity:.8;margin-top:1rem;min-height:1.2em}</style>
</head><body><div class=card><h2>{{.Host}}</h2>
<p>Sign in with Telegram</p>
<a class=btn href="{{.Link}}" target=_blank rel=noopener>Open Telegram</a>
<p>Match code: <code>{{.Code}}</code><br><small>Confirm only if it matches the bot's message.</small></p>
<p id=status>Waiting for you to open Telegram…</p>
<script>
const sid="{{.Sid}}";
async function poll(){
 try{
  const r=await fetch("poll?sid="+encodeURIComponent(sid));
  const j=await r.json();
  const st=document.getElementById("status");
  if(j.status==="confirm") st.textContent="Confirm the sign-in in Telegram.";
  else if(j.status==="ready"){ st.textContent="Signed in, redirecting…"; location.href=j.redirect; return; }
  else if(j.status==="gone"){ st.textContent="This sign-in expired. Reload to retry."; return; }
 }catch(e){}
 setTimeout(poll,2000);
}
poll();
</script></div></body></html>`))

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" {
		http.Error(w, "unsupported response_type", 400)
		return
	}
	if q.Get("client_id") != s.cfg.clientID {
		http.Error(w, "bad client_id", 400)
		return
	}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !s.allowHost[ru.Host] || s.canonRedirect(q.Get("redirect_uri")) != s.cfg.redirect {
		http.Error(w, "redirect_uri mismatch", 400)
		return
	}
	if c, ok := s.rememberedClaims(r); ok {
		s.setRemember(w, c)
		s.mu.Lock()
		code := s.issueCode(c, q.Get("nonce"), q.Get("redirect_uri"))
		s.mu.Unlock()
		http.Redirect(w, r, callbackURL(q.Get("redirect_uri"), url.Values{"code": {code}, "state": {q.Get("state")}}), http.StatusFound)
		return
	}
	if q.Get("prompt") == "none" {
		http.Redirect(w, r, callbackURL(q.Get("redirect_uri"), url.Values{"error": {"login_required"}, "state": {q.Get("state")}}), http.StatusFound)
		return
	}
	if s.cfg.botToken == "" || s.cfg.botUser == "" {
		http.Error(w, "bridge not configured: bot token/username missing", 503)
		return
	}
	sid := randTok(24)
	s.mu.Lock()
	s.pendings[sid] = pending{
		redirect: q.Get("redirect_uri"), state: q.Get("state"), nonce: q.Get("nonce"),
		host: ru.Host, code: randCode(), status: "waiting", expires: time.Now().Add(loginTTL),
	}
	code := s.pendings[sid].code
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	loginTmpl.Execute(w, map[string]string{
		"Host": ru.Host, "Code": code, "Sid": sid,
		"Link": "https://t.me/" + s.cfg.botUser + "?start=" + sid,
	})
}

// poll is polled by the browser; it advances the login and, once confirmed,
// mints the OAuth code and returns the final Forgejo redirect URL.
func (s *server) poll(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("sid")
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pendings[sid]
	if !ok || p.expires.Before(time.Now()) {
		writeJSON(w, 200, map[string]string{"status": "gone"})
		return
	}
	if p.status != "ready" {
		writeJSON(w, 200, map[string]string{"status": p.status})
		return
	}
	if p.issued == "" {
		p.issued = s.issueCode(p.cl, p.nonce, p.redirect)
		s.pendings[sid] = p
	}
	s.setRemember(w, p.cl)
	redir := callbackURL(p.redirect, url.Values{"code": {p.issued}, "state": {p.state}})
	writeJSON(w, 200, map[string]string{"status": "ready", "redirect": redir})
}

// webhook receives Telegram updates (secured by a secret header set at startup).
func (s *server) webhook(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Telegram-Bot-Api-Secret-Token") != s.cfg.webhookSecret {
		http.Error(w, "forbidden", 403)
		return
	}
	var u tgUpdate
	if json.NewDecoder(r.Body).Decode(&u) != nil {
		http.Error(w, "bad update", 400)
		return
	}
	switch {
	case u.Message != nil && strings.HasPrefix(u.Message.Text, "/start"):
		s.onStart(u.Message)
	case u.CallbackQuery != nil:
		s.onCallback(u.CallbackQuery)
	}
	w.WriteHeader(200)
}

func claimsFrom(u tgUser, emailDomain string) claims {
	uname := u.Username
	if uname == "" {
		uname = "tg" + strconv.FormatInt(u.ID, 10)
	}
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name == "" {
		name = uname
	}
	return claims{
		Sub: strconv.FormatInt(u.ID, 10), PreferredUsername: uname, Name: name,
		Email: uname + "@" + emailDomain, EmailVerified: false,
	}
}

func (s *server) onStart(m *tgMessage) {
	fields := strings.Fields(m.Text)
	if len(fields) < 2 {
		s.tg("sendMessage", map[string]any{"chat_id": m.Chat.ID,
			"text": "Hi! To sign in, use the “Sign in with Telegram” button on the site."})
		return
	}
	sid := fields[1]
	s.mu.Lock()
	p, ok := s.pendings[sid]
	if ok && p.status == "waiting" && p.expires.After(time.Now()) {
		p.status, p.cl = "confirm", claimsFrom(m.From, s.cfg.emailDomain)
		p.tgID, p.chatID = m.From.ID, m.Chat.ID
		s.pendings[sid] = p
	}
	s.mu.Unlock()
	if !ok {
		s.tg("sendMessage", map[string]any{"chat_id": m.Chat.ID, "text": "This sign-in link expired. Start again from the site."})
		return
	}
	res, err := s.tg("sendMessage", map[string]any{
		"chat_id": m.Chat.ID,
		"text":    fmt.Sprintf("🔐 Confirm sign-in to %s\nMatch code: %s\n\nOnly confirm if you just started this on that site.", p.host, p.code),
		"reply_markup": map[string]any{"inline_keyboard": [][]map[string]any{
			{{"text": "✅ Confirm sign-in", "callback_data": "c:" + sid}},
			{{"text": "✖ Cancel", "callback_data": "x:" + sid}},
		}},
	})
	if err == nil {
		var sent struct {
			MessageID int64 `json:"message_id"`
		}
		json.Unmarshal(res, &sent)
		s.mu.Lock()
		if pp, ok := s.pendings[sid]; ok {
			pp.msgID = sent.MessageID
			s.pendings[sid] = pp
		}
		s.mu.Unlock()
	}
}

func (s *server) onCallback(cb *tgCallback) {
	action, sid, _ := strings.Cut(cb.Data, ":")
	s.mu.Lock()
	p, ok := s.pendings[sid]
	valid := ok && p.status == "confirm" && p.tgID == cb.From.ID && p.expires.After(time.Now())
	if valid {
		if action == "c" {
			p.status = "ready"
			s.pendings[sid] = p
		} else {
			delete(s.pendings, sid)
		}
	}
	s.mu.Unlock()
	s.tg("answerCallbackQuery", map[string]any{"callback_query_id": cb.ID})
	if !valid {
		return
	}
	if action == "c" {
		s.store.upsert(userRec{TgID: p.tgID, Username: p.cl.PreferredUsername, Name: p.cl.Name,
			ChatID: p.chatID, Updated: time.Now().Unix()})
		s.tg("editMessageText", map[string]any{"chat_id": p.chatID, "message_id": cb.Message.MessageID,
			"text": "✅ Signed in as " + p.cl.Name + ". Return to your browser."})
	} else {
		s.tg("editMessageText", map[string]any{"chat_id": p.chatID, "message_id": cb.Message.MessageID,
			"text": "✖ Sign-in cancelled."})
	}
}

// --- Forgejo notifications ---
//
// Forgejo posts here via a system webhook of type "Forgejo". Routing uses the
// X-Forgejo-Event-Type header (the fine-grained one; plain X-Forgejo-Event
// collapses review kinds into ambiguous groups). Recipients are the people
// involved in the thread, minus whoever caused the event.

type fjUser struct {
	Login string `json:"login"`
}
type fjThread struct { // shared shape of issue and pull_request
	Number             int64    `json:"number"`
	Title              string   `json:"title"`
	HTMLURL            string   `json:"html_url"`
	Merged             bool     `json:"merged"`
	User               fjUser   `json:"user"`
	Assignees          []fjUser `json:"assignees"`
	RequestedReviewers []fjUser `json:"requested_reviewers"`
}
type fjPayload struct {
	Action      string    `json:"action"`
	Issue       *fjThread `json:"issue"`
	PullRequest *fjThread `json:"pull_request"`
	Comment     *struct {
		Body    string `json:"body"`
		HTMLURL string `json:"html_url"`
	} `json:"comment"`
	Review *struct {
		Content string `json:"content"`
	} `json:"review"`
	Repository struct {
		FullName string `json:"full_name"`
		Owner    fjUser `json:"owner"`
	} `json:"repository"`
	Sender fjUser `json:"sender"`
}

// thread returns whichever of issue/pull_request this payload carries.
func (p *fjPayload) thread() *fjThread {
	if p.PullRequest != nil {
		return p.PullRequest
	}
	return p.Issue
}

func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}

// notifyText renders the DM, or "" for events not worth a notification.
func notifyText(eventType string, p *fjPayload) string {
	t := p.thread()
	if t == nil {
		return ""
	}
	esc := html.EscapeString
	var verb, body string

	switch eventType {
	case "issues", "pull_request":
		kind := "issue"
		if eventType == "pull_request" {
			kind = "PR"
		}
		switch {
		case p.Action == "opened":
			verb = "opened " + kind
		case p.Action == "reopened":
			verb = "reopened " + kind
		case p.Action == "closed" && t.Merged:
			verb = "merged " + kind
		case p.Action == "closed":
			verb = "closed " + kind
		default:
			return "" // edits, labels, milestones, sync: too noisy
		}
	case "issue_comment", "pull_request_comment":
		if p.Action != "created" || p.Comment == nil {
			return ""
		}
		verb, body = "commented on", p.Comment.Body
	case "pull_request_review_approved":
		verb = "approved"
	case "pull_request_review_rejected":
		verb = "requested changes on"
	case "pull_request_review_comment":
		verb = "reviewed"
	default:
		return ""
	}
	if p.Review != nil && body == "" {
		body = p.Review.Content
	}

	msg := fmt.Sprintf("<b>%s</b>\n%s %s <a href=\"%s\">#%d %s</a>",
		esc(p.Repository.FullName), esc(p.Sender.Login), verb,
		esc(t.HTMLURL), t.Number, esc(trunc(t.Title, 120)))
	if b := trunc(body, 300); b != "" {
		msg += "\n\n<i>" + esc(b) + "</i>"
	}
	return msg
}

// recipients collects everyone involved in the thread, deduped, minus the
// actor, keeping only users the bridge has a chat_id for.
func (s *server) recipients(p *fjPayload) []userRec {
	logins := []string{p.Repository.Owner.Login}
	if t := p.thread(); t != nil {
		logins = append(logins, t.User.Login)
		for _, u := range append(t.Assignees, t.RequestedReviewers...) {
			logins = append(logins, u.Login)
		}
	}
	var out []userRec
	seen := map[string]bool{strings.ToLower(p.Sender.Login): true}
	for _, l := range logins {
		k := strings.ToLower(l)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if r, ok := s.store.byUsername(l); ok {
			out = append(out, r)
		}
	}
	return out
}

func (s *server) forgejoHook(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", 400)
		return
	}
	if s.cfg.forgejoSecret == "" {
		http.Error(w, "notifications not configured", 503)
		return
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.forgejoSecret))
	mac.Write(raw)
	want := mac.Sum(nil)
	got, err := hex.DecodeString(r.Header.Get("X-Forgejo-Signature"))
	if err != nil || !hmac.Equal(got, want) {
		http.Error(w, "bad signature", 403)
		return
	}
	var p fjPayload
	if json.Unmarshal(raw, &p) != nil {
		http.Error(w, "bad payload", 400)
		return
	}
	// Answer Forgejo immediately; Telegram calls can be slow.
	w.WriteHeader(200)
	et := r.Header.Get("X-Forgejo-Event-Type")
	text := notifyText(et, &p)
	if text == "" {
		return
	}
	go func() {
		for _, u := range s.recipients(&p) {
			if _, err := s.tg("sendMessage", map[string]any{
				"chat_id": u.ChatID, "text": text, "parse_mode": "HTML",
				"link_preview_options": map[string]any{"is_disabled": true},
			}); err != nil {
				log.Printf("notify %s (%s): %v", u.Username, et, err)
			}
		}
	}()
}

func (s *server) clientOK(r *http.Request) bool {
	var cid, csec string
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
		if err != nil {
			return false
		}
		cid, csec, _ = strings.Cut(string(raw), ":")
		if dec, err := url.QueryUnescape(cid); err == nil {
			cid = dec
		}
		if dec, err := url.QueryUnescape(csec); err == nil {
			csec = dec
		}
	} else {
		cid = r.FormValue("client_id")
		csec = r.FormValue("client_secret")
	}
	return hmac.Equal([]byte(cid), []byte(s.cfg.clientID)) &&
		hmac.Equal([]byte(csec), []byte(s.cfg.clientSecret))
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	if !s.clientOK(r) {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	if r.FormValue("grant_type") != "authorization_code" {
		writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	s.mu.Lock()
	g, ok := s.codes[r.FormValue("code")]
	delete(s.codes, r.FormValue("code"))
	s.mu.Unlock()
	if !ok || g.expires.Before(time.Now()) {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	// Forgejo's token call uses ROOT_URL (.me) while the browser leg may have
	// used .kz; compare on the canonical host so both are accepted.
	if s.canonRedirect(r.FormValue("redirect_uri")) != s.canonRedirect(g.redirect) {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now().Unix()
	c := g.claims
	payload := map[string]any{
		"iss": s.cfg.issuer, "sub": c.Sub, "aud": s.cfg.clientID,
		"iat": now, "exp": now + tokenTTL, "auth_time": now,
		"preferred_username": c.PreferredUsername, "name": c.Name,
		"picture": c.Picture, "email": c.Email, "email_verified": c.EmailVerified,
	}
	if g.nonce != "" {
		payload["nonce"] = g.nonce
	}
	idToken, err := s.signJWT(payload)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	at := randTok(32)
	s.mu.Lock()
	s.access[at] = accessTok{claims: c, expires: time.Now().Add(tokenTTL * time.Second)}
	s.gc()
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"access_token": at, "token_type": "Bearer",
		"expires_in": tokenTTL, "id_token": idToken, "scope": "openid profile email",
	})
}

func (s *server) userinfo(w http.ResponseWriter, r *http.Request) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		writeJSON(w, 401, map[string]string{"error": "invalid_token"})
		return
	}
	s.mu.Lock()
	a, ok := s.access[strings.TrimPrefix(h, "Bearer ")]
	s.mu.Unlock()
	if !ok || a.expires.Before(time.Now()) {
		writeJSON(w, 401, map[string]string{"error": "invalid_token"})
		return
	}
	writeJSON(w, 200, a.claims)
}

func main() {
	cfg := config{
		issuer:        strings.TrimRight(mustEnv("OIDC_ISSUER"), "/"),
		botToken:      os.Getenv("TELEGRAM_BOT_TOKEN"),
		botUser:       os.Getenv("TELEGRAM_BOT_USERNAME"),
		clientID:      mustEnv("OIDC_CLIENT_ID"),
		clientSecret:  mustEnv("OIDC_CLIENT_SECRET"),
		redirect:      mustEnv("OIDC_REDIRECT_URI"),
		keyPath:       env("OIDC_KEY_PATH", "/opt/telegram-oidc/private.pem"),
		emailDomain:   env("OIDC_EMAIL_DOMAIN", "telegram.local"),
		listenAddr:    env("OIDC_LISTEN", "127.0.0.1:9675"),
		webhookSecret: env("TELEGRAM_WEBHOOK_SECRET", randTok(24)),
		storePath:     env("OIDC_STORE_PATH", "/opt/telegram-oidc/users.json"),
		forgejoSecret: os.Getenv("FORGEJO_WEBHOOK_SECRET"),
	}
	iu, err := url.Parse(cfg.issuer)
	if err != nil {
		log.Fatalf("parse OIDC_ISSUER: %v", err)
	}
	allow := map[string]bool{iu.Host: true}
	for _, h := range strings.Split(os.Getenv("OIDC_ALT_HOST"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			allow[h] = true
		}
	}
	priv := loadOrCreateKey(cfg.keyPath)
	rk := sha256.Sum256(append([]byte("tg-oidc remember\x00"), x509.MarshalPKCS1PrivateKey(priv)...))
	s := &server{
		cfg: cfg, priv: priv, jwks: buildJWKS(&priv.PublicKey),
		issScheme: iu.Scheme, issHost: iu.Host, issPath: iu.Path,
		allowHost: allow, store: openStore(cfg.storePath), rememberKey: rk[:],
		pendings: map[string]pending{}, codes: map[string]grant{}, access: map[string]accessTok{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /jwks.json", s.jwksHandler)
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("GET /poll", s.poll)
	mux.HandleFunc("POST /tg-webhook", s.webhook)
	mux.HandleFunc("POST /forgejo-hook", s.forgejoHook)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("GET /userinfo", s.userinfo)

	// Register the webhook with Telegram (idempotent; overrides any prior one).
	if cfg.botToken != "" {
		if _, err := s.tg("setWebhook", map[string]any{
			"url": cfg.issuer + "/tg-webhook", "secret_token": cfg.webhookSecret,
			"allowed_updates": []string{"message", "callback_query"},
		}); err != nil {
			log.Printf("setWebhook failed: %v", err)
		} else {
			log.Printf("webhook registered at %s/tg-webhook", cfg.issuer)
		}
	}

	srv := &http.Server{Addr: cfg.listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("tg-oidc listening on %s issuer=%s bot=%v users=%d", cfg.listenAddr, cfg.issuer, cfg.botToken != "", s.store.count())
	fmt.Fprintln(os.Stderr, "ready")
	log.Fatal(srv.ListenAndServe())
}
