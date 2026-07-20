package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Payload skeletons matching Forgejo's structs.hook shapes.
const prMergedJSON = `{
  "action": "closed", "number": 7,
  "pull_request": {"number": 7, "title": "Add cache", "html_url": "https://code.pecheny.me/pecheny/x/pulls/7",
    "merged": true, "user": {"login": "loginftw"},
    "assignees": [{"login": "pecheny"}], "requested_reviewers": [{"login": "nobody"}]},
  "repository": {"full_name": "pecheny/x", "owner": {"login": "pecheny"}},
  "sender": {"login": "loginftw"}}`

const issueCommentJSON = `{
  "action": "created",
  "issue": {"number": 3, "title": "Bug & <script>", "html_url": "https://code.pecheny.me/pecheny/x/issues/3",
    "user": {"login": "pecheny"}, "assignees": []},
  "comment": {"body": "still broken", "html_url": "..."},
  "repository": {"full_name": "pecheny/x", "owner": {"login": "pecheny"}},
  "sender": {"login": "loginftw"}}`

const reviewApprovedJSON = `{
  "action": "reviewed", "number": 7,
  "review": {"type": "pull_request_review_approved", "content": "LGTM"},
  "pull_request": {"number": 7, "title": "Add cache", "html_url": "u", "user": {"login": "pecheny"}},
  "repository": {"full_name": "pecheny/x", "owner": {"login": "pecheny"}},
  "sender": {"login": "loginftw"}}`

func parse(t *testing.T, raw string) *fjPayload {
	t.Helper()
	var p fjPayload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return &p
}

func TestNotifyText(t *testing.T) {
	cases := []struct {
		name, event, raw string
		want             []string // substrings that must appear
		empty            bool
	}{
		{name: "merged PR says merged not closed", event: "pull_request", raw: prMergedJSON,
			want: []string{"merged PR", "#7 Add cache", "<b>pecheny/x</b>", "loginftw"}},
		{name: "comment includes body and escapes title", event: "issue_comment", raw: issueCommentJSON,
			want: []string{"commented on", "#3 Bug &amp; &lt;script&gt;", "<i>still broken</i>"}},
		{name: "review approved uses review content", event: "pull_request_review_approved", raw: reviewApprovedJSON,
			want: []string{"approved", "<i>LGTM</i>"}},
		{name: "label churn is dropped", event: "pull_request",
			raw:   strings.Replace(prMergedJSON, `"action": "closed"`, `"action": "label_updated"`, 1),
			empty: true},
		{name: "unknown event is dropped", event: "push", raw: prMergedJSON, empty: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := notifyText(c.event, parse(t, c.raw))
			if c.empty {
				if got != "" {
					t.Fatalf("want no notification, got %q", got)
				}
				return
			}
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
		})
	}
}

func testServer() *server {
	return &server{store: &userStore{m: map[string]userRec{
		"1": {TgID: 1, Username: "pecheny", ChatID: 1},
		"2": {TgID: 2, Username: "LoginFTW", ChatID: 2}, // case differs from payload
	}}}
}

func TestRecipients(t *testing.T) {
	// owner+assignee pecheny stays (deduped once); actor loginftw is excluded
	// even though its case differs; unknown reviewer is dropped.
	got := testServer().recipients(parse(t, prMergedJSON))
	if len(got) != 1 || got[0].Username != "pecheny" {
		t.Fatalf("want [pecheny], got %+v", got)
	}
}

func TestRecipientsExcludesActorOnly(t *testing.T) {
	// Actor is the owner: nobody else involved -> no DMs (no self-notify).
	raw := strings.Replace(issueCommentJSON, `"sender": {"login": "loginftw"}`, `"sender": {"login": "pecheny"}`, 1)
	if got := testServer().recipients(parse(t, raw)); len(got) != 0 {
		t.Fatalf("want none, got %+v", got)
	}
}

func TestHookSignature(t *testing.T) {
	s := testServer()
	s.cfg.forgejoSecret = "topsecret"
	body := []byte(prMergedJSON)
	sign := func(secret string) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		return hex.EncodeToString(m.Sum(nil))
	}
	for _, c := range []struct {
		name, sig string
		want      int
	}{
		{"valid", sign("topsecret"), 200},
		{"wrong secret", sign("nope"), 403},
		{"missing", "", 403},
		{"garbage", "zzzz", 403},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/forgejo-hook", strings.NewReader(string(body)))
			r.Header.Set("X-Forgejo-Signature", c.sig)
			r.Header.Set("X-Forgejo-Event-Type", "pull_request")
			w := httptest.NewRecorder()
			s.forgejoHook(w, r)
			if w.Code != c.want {
				t.Fatalf("want %d, got %d", c.want, w.Code)
			}
		})
	}
}

func TestHookUnconfigured(t *testing.T) {
	s := testServer() // no forgejoSecret
	r := httptest.NewRequest("POST", "/forgejo-hook", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	s.forgejoHook(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", w.Code)
	}
}
