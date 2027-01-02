# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation and a refetch cooldown, `aud`, per-tenant `iss`,
  `exp` / `nbf` / `iat` with clock skew, `oid`, `idtyp`, no repeated claims), with optional tenant and scope
  requirements. Thread-safe.
- `RanteAppPrincipal`, `RanteAppsException` (with `Status` and `WwwAuthenticate`), `BearerToken`,
  `RanteApps.FrameAncestors`.
- Passes the shared conformance cases (conformance/tokens.json). net8.0 and net10.0.
- Example external app on ASP.NET Core.
- `Rante.Apps.Packaging` (no dependencies): checks `.rante` packages like `rante validate` and Rante's servers
  (`RantePackage`, `RantePackageReader` with `ReadFile` and `ExtractToDirectory`, `RanteManifest`,
  `RantePackagePaths`, `RanteFileTypes`, `RantePackageLimits`): a strict ZIP reader (no ZIP64, encryption or
  overlapping entries; inflation capped at the declared size; CRC-32), manifest.json rules, allowed file types and
  executable sniffing, zip-slip paths, duplicates, symbolic links and zip-bomb limits. Its path and manifest cases
  run through the JavaScript CLI in CI too.
- Versions and connect ports take ASCII digits only, like the CLI (.NET's `\d` matched every Unicode digit, and a
  non-ASCII port digit made `RanteManifest.Validate` throw).
- Data permissions for hosted apps: `RanteManifest.Scopes` gains `graph:me.read`, `graph:users.read`,
  `graph:groups.read`, `graph:departments.read`, `graph:legalentities.read`, `graph:drive.read`,
  `graph:drive.write`, `appdata.user` and `appdata.tenant`, with the text an administrator approves. Any other
  `graph:` permission is refused with the code `permission_not_available`.
- A `connect` origin on `rante.com` or any of its subdomains is refused with the code `connect_host_not_allowed`:
  apps call Rante through the host bridge.
- Lifecycle events (docs/events.md of rante-apps-sdk), with the BCL only: `RanteEventVerifier` checks the Security
  Event Tokens Rante POSTs to an app's events endpoint (ES256 only, `typ` `secevent+jwt`, no `jku` / `x5u` / `jwk` /
  `x5c` / `crit` / `zip`, no repeated members, keys by `kid` from Rante's JWKS kept 10 minutes with one refetch per
  30 seconds, `iss`, `aud`, `iat` age and skew, `jti`, `toe`, `tid`, `seq`, exactly one `urn:rante:app-events:`
  event) and returns a `RanteEvent`, or throws `RanteEventException` carrying the RFC 8935 `Err`.
  `RanteEventVerifier.ChallengeResponse` answers `app.events.verify`; `RanteEventVerifier.ErrorBody` builds the 400
  body. `RanteEventVerifierOptions` (with an injectable `TimeProvider` and `HttpClient`),
  `RanteApps.DefaultEventJwksUrl`, `RanteApps.DefaultEventIssuer`.
- `RanteAppTokenVerifier` refuses tokens whose header `typ` is `secevent+jwt` (with or without `application/`, in any
  case) as `invalid_token`.
- Passes the shared lifecycle event cases (conformance/events.json). The example app receives events at
  `POST /rante/events`.
