# Keycloak 26.8 — Passkey / Password Step-up by ACR (POC)

[![CI](https://github.com/JoWe112/keycloak-acr-routing-poc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/JoWe112/keycloak-acr-routing-poc/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Keycloak](https://img.shields.io/badge/Keycloak-26.8.4-4d4d4d.svg)](https://www.keycloak.org/)
[![Java](https://img.shields.io/badge/Java-21-orange.svg)](https://adoptium.net/)

A proof-of-concept Keycloak 26.8 setup where a **Postman** OAuth2 client picks its login method by
requesting a Level of Authentication via `acr_values`: **password** (low), **passkey** (high), or a
**X.509 client certificate** — which is the **default** (used when no `acr_values` is sent). Issued
tokens carry an **`amr`** claim reflecting the method actually used.

> **Status:** proof-of-concept for local use (HTTP on `:8080`, HTTPS + mutual TLS on `:8443` for
> X.509). See [Production hardening](#production-hardening).

---

## What it demonstrates

Three ACR values map to three Levels of Authentication, and each selects exactly one method:

| Request | LoA | Method | `acr` | `amr` |
|---|---|---|---|---|
| *no* `acr_values` (**default**) | 3 | **X.509 client certificate** (mutual TLS on `:8443`) | `…/loa/x509` | `x509` |
| `acr_values=…/loa/high` | 2 | **identity-first passkey**: username → passkey. A user with no passkey is **denied** (no password fallback) | `…/loa/high` | `hwk` |
| `acr_values=…/loa/low` | 1 | **username + password** | `…/loa/low` | `pwd` |

X.509 is the **default and highest level**: with no `acr_values` (or an explicit `…/loa/x509`) the
client must present a trusted certificate (mapped by its SubjectAltName e-mail); with no certificate
the login is refused. The password and passkey paths never show a certificate prompt, and the
certificate path never shows a password.

Routing is done the **native Keycloak way** (26.2+): **client policies** map each ACR to a separate
authentication flow using the built-in **`acr-condition`** + **`auth-flow-enforcer`** — no custom ACR
code. There are three routing-target flows — **`flow-password`**, **`flow-passkey`**, **`flow-x509`** —
and three policies (`acr-low` → password, `acr-high` → passkey, `acr-x509` → certificate). The policy's
`auth-flow-loa` sets the achieved level, which becomes the token `acr`.

- **No `acr_values`** → the client's `default.acr.values` (`…/loa/x509`) is used → certificate.
- **Multiple `acr_values`** (a space-separated list) → every matching policy runs and the **last wins**;
  policies are ordered low → high → x509, so the **highest** requested method is selected
  (e.g. `acr_values="…/loa/low …/loa/high"` → passkey). *(Keycloak's LoA *condition* would instead
  collapse a multi-valued list to the minimum — the routing avoids that by selecting a whole flow.)*

There is **no custom code**: the realm is stock Keycloak configuration. Users create a passkey the standard
way (see [Creating a passkey](#creating-a-passkey)). A second client, **`postman-cumulative`**, keeps the built-in
**cumulative** LoA flow (`loa/low` → password; default → password **then** passkey) as a contrast.

> **History:** earlier revisions of this PoC did the routing with two custom SPIs
> (`conditional-acr-exact` / `conditional-acr-highest`), on the assumption that vanilla Keycloak couldn't
> select methods disjointly by ACR. That was **wrong for 26.2+** — the native client-policy flow selector
> does exactly this. Up to v1.2.1 a small custom authenticator, `require-passkey-enrolment`, made
> passkey-less users register a passkey on the `loa/high` path after a password. That login was then
> issued `acr=…/loa/high` on the strength of a password alone (#24), so v2.0.0 removed it.

---

## Architecture

```mermaid
flowchart TD
    PM[Postman<br/>oauth.pstmn.io/v1/callback] -->|authorization code + PKCE| KC

    subgraph KC[Keycloak 26.8 · realm 'poc']
      direction TB
      C1[client: postman<br/>ACR routed by client policies]
      C2[client: postman-cumulative<br/>browser flow → browser-stepup-cumulative]
      POL[[client policies<br/>acr-condition + auth-flow-enforcer<br/>→ flow-password / flow-passkey / flow-x509]]
      DENY[[built-in Deny access<br/>passkey-less users on loa/high]]
      AMR[[built-in oidc-amr-mapper<br/>→ amr claim]]
      C1 --- POL
      C1 --- DENY
      C1 --- AMR
      C2 --- AMR
    end
```

ACR→method routing is **native** (client policies: `acr-condition` picks a flow via `auth-flow-enforcer`),
and everything is stock Keycloak: there is no custom provider to build or deploy.

### Creating a passkey

`flow-passkey` is stamped LoA 2 (`…/loa/high`) whichever branch runs, so every way through it has to
prove a passkey. It has no password fallback and no enrolment: a user without a passkey is stopped by
Keycloak's built-in **Deny access** step (`flow-passkey` → `pk-no`), and the message says how to add one.

Users create a passkey with standard Keycloak, after a normal password (`loa/low`) login. That
login's token says `acr=…/loa/low`, as it should:

- **Account Console:** *Account → Signing in*, then set up a passkey there.
- **From the app:** send the logged-in user to the authorization endpoint with
  `kc_action=webauthn-register-passwordless` (add `skip_if_exists=true` to skip users who already have one).
  See [Configure Postman](#configure-postman).

After that, `loa/high` logins use the passkey and get `acr=…/loa/high`, `amr=["hwk"]`.

> **Remaining risk:** anyone who can log in with a user's password can still add a passkey for them
> this way. That's normal Keycloak behaviour. Closing it needs a stronger proof before enrolment, such
> as an email OTP, an existing second factor or an admin-sent enrolment link
> (see [Production hardening](#production-hardening)).

See [docs/authentication-flow.md](docs/authentication-flow.md#passkey-enrolment) for the full write-up.

---

## Quick start

**Prerequisites:** Docker + Docker Compose, OpenSSL, and Python 3 (for the smoke tests).

```bash
./scripts/setup.sh
```

This generates a demo PKI (`scripts/gen-certs.sh`), starts
Keycloak, and imports the `poc` realm. Keycloak comes up at **http://localhost:8080** and, for X.509,
**https://localhost:8443** (admin console `admin` / `admin`).

Smoke-test every path — both flows, both ACR paths, and X.509 (with and without a client cert):

```bash
./scripts/verify.sh
```

Expected output includes `amr=['x509']` for the **default** (certificate) path, `acr='…/loa/low'
amr=['pwd']` for the low path, and `DENIED: no passkey registered` for `alice` on the `loa/high`
(passkey) path, because she has no passkey yet.

Tear down (removes the database volume):

```bash
docker compose down -v
```

### Integration tests

The realm has real integration tests (JUnit 6 + [Testcontainers Keycloak](https://github.com/dasniko/testcontainers-keycloak)).
They boot a genuine Keycloak 26.8.4 container with the actual `realm/poc-realm.json` imported, then drive
authorization-code + PKCE logins and assert the `acr` / `amr` claims for both the routed (`postman`) and
cumulative clients. A small software authenticator (P-256 key, `none` attestation) runs the passkey
ceremonies without a browser, so the tests also cover:

- **a password alone never gets `acr=…/loa/high`**, even when a new passkey is registered along the way (regression test for #24)
- a passkey-less user on `loa/high` is denied
- stock enrolment (`kc_action` after a `loa/low` login) gives `acr=…/loa/low`, and the new passkey then gives `acr=…/loa/high`, `amr=["hwk"]`

Requires a local **JDK 21 + Maven** and a running container engine (Docker Desktop / Rancher Desktop /
colima). The runner auto-detects the Docker endpoint:

```bash
./scripts/it.sh          # mvn verify in integration-tests/
```

The tests live at [`integration-tests/src/test/java/it/westlund/kc/acr/AcrRoutingIT.java`](integration-tests/src/test/java/it/westlund/kc/acr/AcrRoutingIT.java).
The test's Keycloak image is pinned once, as `keycloak.image` in `integration-tests/pom.xml`, to the same
26.8.4 digest as `docker-compose.yml`, and passed to the test by failsafe.

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the same `scripts/it.sh` on every push
to `main` and on every pull request that touches `integration-tests/`, the realm file, `scripts/it.sh` or
the workflow itself. If the tests fail, the failsafe reports are uploaded as a build artifact.

### Updating Keycloak

Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)) opens weekly update PRs for the GitHub
Actions, the test dependencies and the `docker-compose.yml` image. Keycloak is pinned in two places, and
Dependabot only updates the first, so finish a Keycloak PR by hand on its branch:

| Where | What |
|---|---|
| `docker-compose.yml` | the Keycloak `image`, as `tag@sha256:digest` |
| `integration-tests/pom.xml` | `keycloak.image`, the integration-test image: the same `tag@sha256:digest` (Dependabot never touches this) |

Then let CI run the integration tests against the new image, and run `scripts/verify.sh` on the compose
stack (it covers X.509, which the integration tests don't).

---

## Configure Postman

### Option A — import the ready-made collection (recommended)

Import [`postman/keycloak-acr-poc.postman_collection.json`](postman/keycloak-acr-poc.postman_collection.json)
(Postman → *Import*). It contains five pre-wired requests across both clients and every ACR path.

To run one: open a request → **Authorization** tab → **Get New Access Token** → log in as
**`alice` / `alice`** → **Use Token** → **Send**. After Send, open the **Visualize** tab to see the
decoded `acr` / `amr`; they're also logged to the Postman Console (*View → Show Postman Console*), and
the raw token is stored in the `accessToken` collection variable.

The collection uses **Authorize using browser**, so login opens in your **system browser** (Chrome/Safari)
— which supports real passkeys, so the default passkey path can complete there too. The callback
`https://oauth.pstmn.io/v1/callback` is already an allowed redirect URI on both clients.

The ACR path is baked into each request's **Auth URL** (e.g. `?acr_values=http://example.com/loa/low`),
so you don't have to add parameters by hand. Collection variables (`baseUrl`, `realm`, client IDs,
`redirectUri`) are editable under the collection's *Variables* tab. The clients are **public** (PKCE,
no secret). Passkey login needs a platform/virtual authenticator, so the password paths are the ones
that complete inside Postman's popup — see [Testing passkeys](#testing-passkeys-manual-needs-a-virtual-authenticator).

### Option B — configure a request by hand

Create a request and set **Authorization → OAuth 2.0**:

| Field | Value |
|---|---|
| Grant type | Authorization Code (With PKCE) |
| Auth URL | `http://localhost:8080/realms/poc/protocol/openid-connect/auth` |
| Access Token URL | `http://localhost:8080/realms/poc/protocol/openid-connect/token` |
| Callback URL | `https://oauth.pstmn.io/v1/callback` |
| Client ID | `postman` (exact) or `postman-cumulative` |
| Code Challenge Method | SHA-256 |
| Scope | `openid` |

Log in as **`alice` / `alice`**.

**Pick a method** with an auth-request parameter (Postman: *Advanced Options → Auth Request → additional
parameters*): `acr_values = http://example.com/loa/low` for password, `…/loa/high` for passkey, or
`…/loa/x509` for the certificate. With **no** `acr_values` you get the **default**, X.509 — so a
certificate is required (see the X.509 section below).

**Create a passkey:** on the **password** (`loa/low`) request, add `kc_action = webauthn-register-passwordless`
(optionally `skip_if_exists = true`). This is a **skippable**, application-initiated action: after the
password, the user is offered passkey creation and can cancel. The token from this login says `loa/low`.
The `loa/high` path never creates passkeys.

Decode the returned token (e.g. at jwt.io) and inspect the `acr` and `amr` claims.

---

## Testing passkeys (manual, needs a virtual authenticator)

In a browser, passkey ceremonies need an authenticator. To try passkey login and enrolment by hand:

1. Open the login in **Chrome**. DevTools → **⋮ → More tools → WebAuthn** → *Enable virtual
   authenticator environment* → add a **CTAP2 / internal, resident-key, user-verification** authenticator.
2. Enrol: log in as `alice` / `alice` with `acr_values=http://example.com/loa/low` **and**
   `kc_action=webauthn-register-passwordless`. After the password you're prompted to **create a
   passkey**; register it against the virtual authenticator. (Or set one up in the Account Console under
   *Signing in*.) Before this, `loa/high` refuses `alice` with "No passkey is registered…".
3. Log in again with `acr_values=…/loa/high` — enter the username, and now the **passkey** is used
   directly (no password). The token's `amr` is `["hwk"]`.

---

## X.509 client-certificate login

X.509 is the **default** login method and its own highest LoA level (level 3): a request with **no**
`acr_values` (or an explicit `…/loa/x509`) requires a trusted **client certificate** over mutual TLS on
`:8443`. `scripts/gen-certs.sh` creates a demo CA, Keycloak's server cert, and a client cert for
`alice` whose **SubjectAltName e-mail** (`alice@example.com`) maps to the account.

Quickest check (already part of `verify.sh`):

```bash
python3 scripts/test_x509.py --default   # no acr_values (default) + cert -> acr=…/loa/x509, amr=['x509']
python3 scripts/test_x509.py             # explicit acr=…/loa/x509 + cert -> same
python3 scripts/test_x509.py --no-cert   # no cert -> login refused (X.509 is required)
```

In **Postman**, use the **"X.509 client cert (loa/x509)"** request with **"Authorize using browser" ON**
and import `certs/alice.p12` (password `changeit`) into your **OS keychain / browser cert store** — the
*system browser* presents the certificate during the TLS handshake. Postman's own
*Settings → Certificates* client certs are **not** presented on the OAuth *authorize* leg (the embedded
auth window), so the non-browser mode can't do mutual TLS here; use the browser or the script.

> Keycloak runs with `KC_HTTPS_CLIENT_AUTH=request` (certificate optional) and trusts the demo CA via
> `KC_TRUSTSTORE_PATHS`. The `certs/` dir is git-ignored — regenerate with `scripts/gen-certs.sh`.
> If `test_x509.py` fails with *"CA cert does not include key usage extension"*, your `certs/` were
> made by an older `gen-certs.sh` that Python 3.13+ rejects. Regenerate them with
> `FORCE=1 scripts/gen-certs.sh`, then `docker compose restart`.

---

## Repository layout

```
docker-compose.yml            Keycloak 26.8.4 (digest-pinned), realm import, certs mount
realm/poc-realm.json          Importable realm: clients, flows, ACR→LoA map, AMR mapper, user
integration-tests/            Test-only Maven project: integration tests against a real Keycloak
certs/                        Demo PKI (git-ignored; generated by scripts/gen-certs.sh)
postman/keycloak-acr-poc.postman_collection.json   Importable Postman collection
scripts/
  setup.sh                    Gen certs + start + wait healthy
  gen-certs.sh                Generate the demo CA / server cert / alice client cert
  it.sh                       Run the integration tests (mvn verify)
  build_realm.py              Rebuild the realm from scratch via Admin REST (source of truth)
  test_flow.py                Scripted auth-code+PKCE login; prints acr/amr
  test_x509.py                Scripted mutual-TLS login with alice's client cert
  verify.sh                   Run all smoke-test scenarios (incl. X.509)
CHANGELOG.md                  Release history (Keep a Changelog)
SECURITY.md                   Vulnerability disclosure policy
.github/CODEOWNERS            Default reviewer for pull requests
.github/workflows/ci.yml      CI: runs the integration tests
.github/dependabot.yml        Weekly dependency update PRs (actions, Maven, compose image)
docs/authentication-flow.md   Deep dive: flows, the cumulative-vs-exact problem, AMR + X.509 wiring
docs/porting-to-an-existing-realm.md  Admin-console runbook to set this up on another Keycloak
```

### Regenerating the realm

`realm/poc-realm.json` is imported on startup. To rebuild it against a running server (e.g. after
changing the flow) and re-export:

```bash
python3 scripts/build_realm.py        # rebuilds the 'poc' realm live
# then export via the admin console or partial-export and re-inject the test user
```

---

## Production hardening

This POC intentionally cuts corners. Before anything real:

- **HTTPS everywhere** (`start` not `start-dev`, real hostname, TLS). Passkeys require a secure context.
- Use a **confidential client** or front the token endpoint with an API gateway; drop `webOrigins: "+"`.
- Use a **managed database** (Postgres), not dev-mode H2.
- Set a real **WebAuthn attestation** policy and pin acceptable AAGUIDs if you must vet authenticators.
- Reconsider `loa-max-age = 0` (re-auth every request); pick a real SSO validity window.
- **Passkey enrolment:** a password login is enough to add a passkey (Account Console or `kc_action`), so
  a stolen password can become a lasting passkey. Require a stronger proof before enrolment: an email OTP
  or magic link, an existing second factor, or an admin-sent enrolment email (`execute-actions-email`).
- Turn on **brute-force detection** (it's off here), since the password is what guards enrolment.
- **X.509 / mTLS:** the PKI here is a throwaway demo (self-signed CA, no-passphrase keys, no CRL/OCSP).
  For real use, issue certs from a proper CA, enable revocation checking (`x509-cert-auth.crl-*` /
  `-ocsp-*`), and consider `KC_HTTPS_CLIENT_AUTH=required` where every caller must present a cert.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md) for how, which versions are
supported, and which demo settings are deliberately insecure (and so out of scope).

## License

Apache-2.0 — see [LICENSE](LICENSE).
