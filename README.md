# Rante Apps server SDK for .NET

Two libraries for the servers of Rante apps, .NET 8 or later:

- **Rante.Apps** checks, on your server, the access tokens your Rante app's frontend gets from
  [`Rante.getAccessToken()`](https://github.com/rante-corporation/rante-apps-sdk/tree/main/packages/sdk), and tells
  you who and which tenant each request is for. Built on
  [Microsoft.IdentityModel.JsonWebTokens](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet).
  It also checks the [lifecycle events](#lifecycle-events) Rante sends your app's server (with the BCL only).
- **Rante.Apps.Packaging** checks `.rante` packages and `manifest.json` files with the rules Rante's servers use
  (see [Check packages](#check-packages)). No dependencies.

What a token contains and what is checked: [docs/tokens.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/tokens.md).
The same checks, error codes and test cases exist for [Node.js](https://github.com/rante-corporation/rante-apps-sdk-node),
[Python](https://github.com/rante-corporation/rante-apps-sdk-python), [Java](https://github.com/rante-corporation/rante-apps-sdk-java),
[Go](https://github.com/rante-corporation/rante-apps-sdk-go) and [PHP](https://github.com/rante-corporation/rante-apps-sdk-php).

Status: 0.1.0. Rante's hosting of apps is being built to this design; tokens are issued once it is live.

## Install

Not published to NuGet yet: add the repository as a git submodule (or copy `src/Rante.Apps`) and reference the project.

```bash
git submodule add https://github.com/rante-corporation/rante-apps-sdk-dotnet external/rante-apps-sdk-dotnet
dotnet add reference external/rante-apps-sdk-dotnet/src/Rante.Apps/Rante.Apps.csproj
dotnet add reference external/rante-apps-sdk-dotnet/src/Rante.Apps.Packaging/Rante.Apps.Packaging.csproj
```

## Check tokens

```csharp
using Rante.Apps;

// One verifier per app, as a singleton: it caches Rante Login's signing keys and is thread-safe.
builder.Services.AddSingleton(new RanteAppTokenVerifier(new RanteAppTokenVerifierOptions
{
    ClientId = builder.Configuration["RANTE_CLIENT_ID"]!,
}));

app.MapGet("/api/me", async (HttpContext context, RanteAppTokenVerifier verifier) =>
{
    try
    {
        var token = BearerToken.FromAuthorizationHeader(context.Request.Headers.Authorization.ToString()) ?? "";
        var principal = await verifier.VerifyAsync(token, context.RequestAborted);
        return Results.Json(new { principal.UserId, principal.TenantId, principal.Scopes });
    }
    catch (RanteAppsException error)
    {
        if (error.WwwAuthenticate is { } challenge) context.Response.Headers.WWWAuthenticate = challenge;
        return Results.Json(new { error = error.Code, message = error.Message }, statusCode: error.Status);
    }
});
```

Your pages should send `Content-Security-Policy: frame-ancestors https://portal.rante.com`
(`RanteApps.FrameAncestors`) so that only Rante can frame them.

## Options

| Property | Default | |
|---|---|---|
| `ClientId` | (required) | Your app's Application (client) ID. |
| `Tenants` | any tenant | Accept tokens of these tenants only (`tenant_not_allowed` otherwise). |
| `RequiredScopes` | none | Scopes every token must have (`insufficient_scope` otherwise). |
| `ExtraAudiences` | none | Audiences accepted besides the client ID, such as `api://{clientId}`. |
| `Authority` | `https://login.rante.com` | http is accepted for localhost only, for tests. |
| `ClockSkew` | 60 seconds | Clock difference tolerated for `exp`, `nbf` and `iat`. |
| `Algorithms` | `["RS256"]` | `RS256` and `ES256` are supported. |
| `Timeout` | 5 seconds | For each request to Rante Login. |
| `JwksCooldown` | 30 seconds | Minimum time between two key fetches (an unknown `kid` triggers one). |
| `JwksMaxAge` | 10 minutes | How long fetched keys are used before they are fetched again. |
| `HttpClient` | a shared client | For proxies or tests. |

## The principal

`RanteAppPrincipal` is a record: `UserId` (oid), `TenantId` (tid), `Subject` (sub: stable, different for every
app), `Name`, `Username` (preferred_username), `Email`, `AppId` (your client ID), `AuthorizedParty` (azp), `Scopes`
(from scp), `Roles`, `IssuedAt`, `ExpiresAt`, `Issuer` and `Claims` (every claim as a `JsonElement`).

## Errors

`VerifyAsync` throws `RanteAppsException` with `Code` one of `missing_token`, `invalid_token`, `token_expired` (401),
`tenant_not_allowed`, `insufficient_scope` (403), `discovery_failed`, `network_error` (503) or
`invalid_configuration` (500). `Status` is that HTTP status and `WwwAuthenticate` the header value to send with it
(or `null`).

A lifecycle event token (header `typ` `secevent+jwt`) is never an access token: `VerifyAsync` refuses it with
`invalid_token`.

## Lifecycle events

Rante tells your app's server when something changes for it in a tenant: installed, consent updated, turned off or
on, access added or removed, uninstalled, data closed or purged, and so on. Each event is a Security Event Token
(RFC 8417) signed with ES256 and POSTed to the endpoint registered in your listing's Events tab. The event types and
their `data`: [docs/events.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/events.md).
`RanteEventVerifier` checks them with the BCL only (`System.Security.Cryptography`, `System.Text.Json`, `HttpClient`).

```csharp
using Rante.Apps;

// One verifier per app, as a singleton: it caches Rante's event signing keys and is thread-safe.
builder.Services.AddSingleton(new RanteEventVerifier(new RanteEventVerifierOptions
{
    AppId = builder.Configuration["RANTE_CLIENT_ID"]!,
}));

app.MapPost("/rante/events", async (HttpContext context, RanteEventVerifier events) =>
{
    using var reader = new StreamReader(context.Request.Body); // read at most 64 KiB in a real app
    try
    {
        var evt = await events.VerifyAsync(await reader.ReadToEndAsync(context.RequestAborted), context.RequestAborted);
        if (evt.Type == "app.events.verify")
        {
            return Results.Json(RanteEventVerifier.ChallengeResponse(evt)); // {"challenge": "..."}
        }

        // evt.Id (the same on every delivery: skip repeats), evt.Type ("app.uninstalled", ...), evt.TenantId,
        // evt.Sequence, evt.OccurredAt and evt.Data (a JsonElement)
        return Results.StatusCode(202);
    }
    catch (RanteEventException error)
    {
        return Results.Json(RanteEventVerifier.ErrorBody(error), statusCode: 400); // {"err": "...", "description": "..."}
    }
});
```

| Property | Default | |
|---|---|---|
| `AppId` | (required) | Your app's Application (client) ID: the audience of its events. |
| `JwksUrl` | `https://api.rante.com/api/v1/app-events/keys` | http is accepted for localhost only, for tests. |
| `Issuer` | `https://api.rante.com/app-events` | Compared exactly. |
| `MaxAge` | 5 minutes (300 seconds) | How old a token's signing time (`iat`) may be. |
| `ClockSkew` | 60 seconds | How far in the future `iat` may be. It does not extend `MaxAge`. |
| `Timeout` | 5 seconds | For each request for the keys. |
| `TimeProvider` | `TimeProvider.System` | The clock, for tests. |
| `HttpClient` | a shared client | For proxies or tests. |

`VerifyAsync(body)` returns a `RanteEvent` record: `Id` (jti), `Type` (without the `urn:rante:app-events:` prefix),
`TenantId` (tid), `Sequence` (seq), `IssuedAt` (iat), `OccurredAt` (toe) and `Data` (a `JsonElement`). Rante signs
every delivery afresh, so `IssuedAt` is recent even when the change (`OccurredAt`) is days old. The keys are kept 10
minutes; an unknown `kid` fetches them again at most once per 30 seconds.

`VerifyAsync` throws `RanteEventException` with `Err` the RFC 8935 code, decided in this order: `invalid_request`
(the body is not a JWS, is longer than 65,536 characters, or its header is not
`{"alg":"ES256","typ":"secevent+jwt","kid":...}`; `jku`, `x5u`, `jwk`, `x5c`, `crit` and `zip` are refused),
`invalid_key` (no key of the JWKS has the `kid`, or the keys could not be fetched), `authentication_failed`,
`invalid_issuer`, `invalid_audience`, then `invalid_request` for every other claim. `Description` says why; answer
400 with `RanteEventVerifier.ErrorBody(error)`. Bad options throw `RanteAppsException` (`invalid_configuration`).

## Check packages

`Rante.Apps.Packaging` applies the rules of [docs/package-format.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/package-format.md)
and [docs/manifest.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/manifest.md), the same
rules as `rante validate` in [@rante/cli](https://github.com/rante-corporation/rante-apps-sdk/tree/main/packages/cli),
in the same order:

1. The ZIP signature (`50 4B 03 04`) and the 50 MiB limit.
2. `manifest.json` at the root, checked in memory; the entry point and icon present; allowed file types only, and no
   executable content.
3. Every path relative and inside the package (no zip slip), no duplicate or case-only duplicate names, no symbolic
   links, and zip-bomb limits.

The ZIP reader is strict: no ZIP64, split archives or encryption; stored and deflate only; every local header must
agree with the central directory; no overlapping entries or data before the first entry; inflation stops at the
declared size, and every file's CRC-32 is checked. Nothing is inflated until the archive's structure and paths pass.

```csharp
using Rante.Apps.Packaging;

byte[] package = await File.ReadAllBytesAsync("hello-rante-1.0.0.rante");
var reader = RantePackageReader.Open(package);
if (!reader.Validation.IsValid)
{
    foreach (var error in reader.Validation.Errors)
    {
        Console.WriteLine($"{error.Code}: {error.Message}");
    }

    return;
}

string id = reader.Validation.Manifest!.Value.GetProperty("id").GetString()!;
string version = reader.Validation.Manifest!.Value.GetProperty("version").GetString()!;
foreach (var file in reader.Validation.Files)
{
    // file.Path, file.Size, file.ContentType (serve it with this and nosniff), file.Sha256
    byte[] content = reader.ReadFile(file.Path); // size, CRC-32 and SHA-256 are checked again
    // ...store content under apps/{id}/{version}/{file.Path}
}
```

- `RantePackage.Validate(bytes or stream, limits)` checks without keeping the package; a stream is read up to the
  limit plus one byte.
- `RantePackageReader.ExtractToDirectory(folder)` writes a valid package into a new or empty folder.
- `RanteManifest.Parse(bytes)` and `RanteManifest.Validate(element)` check a `manifest.json` on its own, as for
  external apps, which are registered with their manifest alone.
- `RanteManifest.Scopes` lists the permissions an app can ask for, with the text an administrator approves. Besides
  the host scopes (`user.read`, `notifications`, ...) it holds the data permissions: `graph:me.read`,
  `graph:users.read`, `graph:groups.read`, `graph:departments.read`, `graph:legalentities.read`, `graph:drive.read`,
  `graph:drive.write` (Rante Graph data, for the person using the app), `appdata.user` and `appdata.tenant` (the
  app's own storage). Any other `graph:` permission is refused with `permission_not_available`, and a `connect`
  origin on `rante.com` or a subdomain of it with `connect_host_not_allowed`.
- `RantePackagePaths.Check(path)` and `RanteFileTypes.Check(path)` are the path and file-type rules.
- `RantePackageLimits.Default` holds the servers' limits (50 MiB package, 5000 entries, 50 MiB per file, 200 MiB
  unpacked, 64 KiB manifest, at most 200 times compression for files from 1 MiB). Pass others with
  `RantePackageLimits.Default with { MaxFileBytes = ... }`.

Errors have a stable `Code` (such as `not_a_zip`, `manifest_invalid`, `permission_not_available`, `path_traversal` or
`compression_ratio`; the list is in docs/package-format.md), a `Message`, and `Path` or `Field` when they are about
one file or one manifest field.

## Example

[examples/AspNetCore](examples/AspNetCore) is a complete external app on ASP.NET Core minimal APIs: a page that asks
Rante for a token, an `/api/me` endpoint that checks it, and `POST /rante/events`, which receives the app's lifecycle
events (64 KiB at most; event IDs kept 7 days so that a repeated delivery is answered `202` without acting again).

```bash
cd examples/AspNetCore
RANTE_CLIENT_ID=<your-app-id> dotnet run
```

Rante opens external apps from an `https://` address, so register the server behind one in
[manifest.json](examples/AspNetCore/manifest.json).

## Tests

```bash
dotnet test
```

`tests/Rante.Apps.Tests/conformance/tokens.json` and `tests/Rante.Apps.Tests/conformance/events.json` are copies of
[conformance/tokens.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/tokens.json) and
[conformance/events.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/events.json): the
cases every server SDK passes. The tests sign them with keys generated for the run and answer the key requests in
process; nothing leaves the machine.

`tests/Rante.Apps.Packaging.Tests/conformance` holds path and manifest cases. CI also runs them through the
JavaScript CLI, so both implementations provably apply the same rules:

```bash
node tools/check-vectors.mjs ../rante-apps-sdk   # path to a checkout of rante-apps-sdk
```

## License

[MIT](LICENSE). Report security problems privately through this repository's Security tab.
