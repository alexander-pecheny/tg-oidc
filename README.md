# tg-oidc

Minimal OpenID Connect provider bridging **Telegram Login → Forgejo**, so
`code.pecheny.me` can offer "Sign in with Telegram". Pure Go standard library,
single static binary, no external dependencies.

## Why deep-link login

Telegram's *Login Widget* is locked to one domain per bot. This instance is also
reachable via `code.pecheny.kz` (a censorship-circumvention alias), so a widget
would need a second bot. Instead we use a **deep link** (`t.me/<bot>?start=<sid>`),
which is domain-agnostic: **one bot serves every front-end domain**.

As a bonus, deep-link login requires the user to press *Start*, which is exactly
what lets a bot DM them later — so each login records the user's `chat_id`
(`OIDC_STORE_PATH`) as the foundation for future notifications.

## Flow

1. Forgejo → `/authorize` → bridge renders a page with a `t.me/<bot>?start=<sid>`
   link and a match code; the browser polls `/poll?sid=<sid>`.
2. User taps the link → Telegram sends `/start <sid>` to the bot via webhook.
3. Bot asks the user to confirm (inline button); the match code lets them verify
   they're approving their own sign-in (login-CSRF guard).
4. Confirm → session `ready`; `/poll` mints the OAuth `code` and returns the
   Forgejo redirect (on whichever domain the user started).
5. Forgejo `/token` → RS256 `id_token`.

Telegram gives no email, so the bridge synthesizes `<user>@OIDC_EMAIL_DOMAIN`.

## Multi-domain

`ROOT_URL` pins Forgejo's OAuth URLs to `code.pecheny.me`. The `.kz` relay
rewrites the redirect `Location` host `code.pecheny.me` → `code.pecheny.kz`, so
the whole flow stays on `.kz`. The bridge accepts any redirect host in
`OIDC_ALT_HOST` (allowlisted — prevents open redirects) and returns the user to
the host they started on. Forgejo's server-side token call still uses `.me`; the
bridge compares `redirect_uri` on the canonical host so both legs match.

## Endpoints

`/.well-known/openid-configuration`, `/jwks.json`, `/authorize`, `/poll`,
`/tg-webhook` (Telegram, secret-header protected), `/token`, `/userinfo`,
`/healthz`.

## Build & deploy

```sh
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o tg-oidc .
install -o root -g tgoidc -m 750 tg-oidc /opt/telegram-oidc/tg-oidc
# config: see env.example -> /opt/telegram-oidc/tg-oidc.env
# service: see deploy/tg-oidc.service
systemctl restart tg-oidc
```

Mounted behind Caddy at the issuer path (`handle_path /-/telegram-oauth/*` strips
the prefix so the bridge sees root routes). The webhook is (re)registered with
Telegram on every start.

## Config

See [`env.example`](env.example).
