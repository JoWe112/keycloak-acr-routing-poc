# Security Policy

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Report it privately through GitHub instead:
**[Report a vulnerability](https://github.com/JoWe112/keycloak-acr-routing-poc/security/advisories/new)**
(the repository's **Security** tab → **Report a vulnerability**).

Please include:

- what's affected (the realm config, a script, the integration tests, the docs)
- the version or commit
- steps to reproduce, and what an attacker gains

You should get an acknowledgement within **7 days**. Once the issue is confirmed, a fix is released and
the advisory is published, crediting you unless you'd rather stay anonymous.

## Supported versions

Only the latest release gets security fixes.

| Version | Supported |
|---|---|
| 2.0.x | ✅ |
| < 2.0 | ❌ (1.x issues password-only logins `acr=loa/high`, see #24) |

Since 2.0 there is no custom Keycloak code: the PoC is realm configuration, tested against the Keycloak
version in the release notes. Vulnerabilities in **Keycloak itself** should go to the
[Keycloak project](https://github.com/keycloak/keycloak/security/policy).

## Scope

This repository is a **proof of concept**. It deliberately uses insecure demo settings, and these are
**not** vulnerabilities:

- the demo credentials (`admin/admin`, `alice/alice`, the `changeit` PKCS#12 password)
- the throwaway demo PKI from `scripts/gen-certs.sh` (self-signed CA, unencrypted keys, no CRL/OCSP)
- dev-mode Keycloak, H2, public clients and `webOrigins: "+"`

These are listed under [Production hardening](README.md#production-hardening).

**In scope**, for example: a way to complete the `loa/high` (passkey) or `loa/x509` path without the
required credential, a token whose `acr` claims more than the login proved, or docs that would lead
someone to a weaker configuration than they describe.

**Known and documented:** a password login can add a passkey (Account Console or `kc_action`), so a
stolen password can become a passkey. That's standard Keycloak behaviour, and
[Production hardening](README.md#production-hardening) lists stronger options.
