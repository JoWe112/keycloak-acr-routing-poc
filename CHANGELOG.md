# Changelog

All notable changes to the `require-passkey-enrolment` provider (`providers-src/`) and the PoC
around it are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.1] - 2026-12-28

Documentation only. The provider's code is unchanged since 1.2.0.

### Added
- `docs/porting-to-an-existing-realm.md`: an admin-console-only runbook for setting up the ACR routing
  in an existing realm on another Keycloak. (#2)
- `SECURITY.md` (private vulnerability reporting through GitHub, supported versions, scope) and
  `.github/CODEOWNERS`. (#20)

## [1.2.0] - 2026-12-28

### Added
- GitHub Actions CI workflow that runs the provider integration test on pushes to `main` and on
  pull requests that touch the provider, the realm or the workflow. (#7)
- Dependabot config for GitHub Actions, Maven and the docker-compose image, plus README steps for
  bumping Keycloak in lockstep. (#9)

### Changed
- Test and build dependencies: JUnit 6.1.3, Jackson 2.23.1, testcontainers-keycloak 4.4.1,
  surefire/failsafe 3.7.0. All Jackson modules are now aligned through `jackson-bom`. (#13)
- Upgraded Keycloak from 26.4.7 to 26.8.4. `keycloak.version`, the integration-test image and the
  docker-compose image move together, pinned to `26.8.4@sha256:d6fa62cd…`. The provider is built
  against 26.8.4. (#14)

### Fixed
- `scripts/gen-certs.sh` now gives the demo CA `keyUsage` and the leaf certs `keyUsage` and
  `authorityKeyIdentifier`, so `test_x509.py` works under Python 3.13+ strict X.509 verification.
  Regenerate existing certs with `FORCE=1 scripts/gen-certs.sh`. (#16)

## [1.1.1] - 2026-12-28

### Changed
- Moved the authenticator and factory from `it.westlund.kc.acr` to `it.westlund.kc.passkey`. The
  provider ID (`require-passkey-enrolment`) is unchanged, so realm configuration is unaffected. (#5)
- Use Keycloak's `WebAuthnPasswordlessRegisterFactory.PROVIDER_ID` instead of a hard-coded
  `"webauthn-register-passwordless"`. (#5)
- The integration test now boots `quay.io/keycloak/keycloak:26.4.7`, pinned by digest (the same one
  `docker-compose.yml` uses), instead of the moving `26.4` tag. The image is set once in `pom.xml`. (#5)
- Added Javadoc to the factory and full Apache-2.0 license headers. (#5)

## [1.1.0] - 2026-12-28

### Fixed
- `require-passkey-enrolment` fails closed: if the `webauthn-register-passwordless` required action
  is disabled or missing, it logs a warning and fails the flow. Before, a passkey-less user could
  finish the `loa/high` path with only a password. (#3)
- Calling the authenticator without a user fails (`UNKNOWN_USER`) instead of succeeding. (#3)

### Changed
- Help text and docs now say that passkey enrolment on the `loa/high` path is mandatory. (#3)

## 1.0.0 - 2026-08-07 (untagged)

### Added
- Initial PoC: native ACR-based login-method routing (client policies with `acr-condition` and
  `auth-flow-enforcer`), the `require-passkey-enrolment` authenticator, realm import,
  docker-compose setup, Postman collection, smoke tests and integration test.

[Unreleased]: https://github.com/JoWe112/keycloak-acr-routing-poc/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/JoWe112/keycloak-acr-routing-poc/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/JoWe112/keycloak-acr-routing-poc/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/JoWe112/keycloak-acr-routing-poc/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/JoWe112/keycloak-acr-routing-poc/releases/tag/v1.1.0
