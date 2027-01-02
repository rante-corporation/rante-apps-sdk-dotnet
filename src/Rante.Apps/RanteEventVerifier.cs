using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Rante.Apps;

/// <summary>Options of <see cref="RanteEventVerifier"/>.</summary>
public sealed class RanteEventVerifierOptions
{
    /// <summary>Your app's Application (client) ID: the audience (aud) of its events.</summary>
    public required string AppId { get; init; }

    /// <summary>The JWKS of Rante's event signing keys. Default https://api.rante.com/api/v1/app-events/keys. http is accepted for localhost only, for tests.</summary>
    public string JwksUrl { get; init; } = RanteApps.DefaultEventJwksUrl;

    /// <summary>The issuer (iss) every event carries, compared exactly. Default https://api.rante.com/app-events.</summary>
    public string Issuer { get; init; } = RanteApps.DefaultEventIssuer;

    /// <summary>How old a token's signing time (iat) may be. Default 5 minutes (300 seconds), at most 1 hour.</summary>
    public TimeSpan MaxAge { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>How far in the future a token's signing time (iat) may be. Default 60 seconds, at most 10 minutes. It does not extend <see cref="MaxAge"/>.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Timeout of each request for the keys. Default 5 seconds.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>The clock (for tests). Default TimeProvider.System.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The HttpClient that fetches the keys (for proxies or tests). A shared client is used when null.</summary>
    public HttpClient? HttpClient { get; init; }
}

/// <summary>A verified lifecycle event.</summary>
public sealed record RanteEvent
{
    /// <summary>The event ID (jti): the same on every delivery of the event, so a repeat can be recognized.</summary>
    public required string Id { get; init; }

    /// <summary>The event type without the urn:rante:app-events: prefix, such as app.uninstalled.</summary>
    public required string Type { get; init; }

    /// <summary>The tenant the event is about (tid), in lower case.</summary>
    public required string TenantId { get; init; }

    /// <summary>Rante's sequence number of the event (seq); 0 for app.events.* events.</summary>
    public required long Sequence { get; init; }

    /// <summary>When Rante signed this delivery (iat). Every delivery is signed afresh.</summary>
    public required DateTimeOffset IssuedAt { get; init; }

    /// <summary>When the change happened (toe).</summary>
    public required DateTimeOffset OccurredAt { get; init; }

    /// <summary>The event's data, a JSON object (docs/events.md lists it for each type).</summary>
    public required JsonElement Data { get; init; }
}

/// <summary>A refused event, with its RFC 8935 error code. Answer it with 400 and <see cref="RanteEventVerifier.ErrorBody"/>.</summary>
public sealed class RanteEventException : Exception
{
    /// <summary>Creates the exception.</summary>
    public RanteEventException(string err, string description, Exception? innerException = null)
        : base(description, innerException)
    {
        Err = err;
    }

    /// <summary>invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience.</summary>
    public string Err { get; }

    /// <summary>A short description of the refusal (the message).</summary>
    public string Description => Message;

    /// <summary>The HTTP status to answer with: always 400.</summary>
    public int Status => 400;
}

/// <summary>
/// Checks the lifecycle events Rante POSTs to an app's events endpoint: Security Event Tokens (RFC 8417) signed with
/// ES256, as described in docs/events.md of github.com/rante-corporation/rante-apps-sdk. Create one per app and reuse it
/// (for example as a singleton): it keeps Rante's event signing keys for 10 minutes, and an unknown kid fetches them
/// again at most once per 30 seconds. Thread-safe. Uses the BCL only.
/// </summary>
public sealed partial class RanteEventVerifier
{
    private const string EventPrefix = "urn:rante:app-events:";
    private const string VerifyEventType = "app.events.verify";
    private const int MaxTokenLength = 65536;
    private const double MaxNumericDate = 253402300799; // 9999-12-31T23:59:59Z
    private static readonly TimeSpan KeysMaxAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan KeysCooldown = TimeSpan.FromSeconds(30);
    private static readonly HttpClient SharedHttpClient = new() { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly string[] ForbiddenHeaderMembers = ["jku", "x5u", "jwk", "x5c", "crit", "zip"];
    private static readonly string[] LocalHosts = ["localhost", "127.0.0.1", "[::1]", "::1"];

    private readonly double _maxAgeSeconds;
    private readonly double _clockSkewSeconds;
    private readonly TimeSpan _timeout;
    private readonly TimeProvider _time;
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private volatile KeySet? _keys;
    private DateTimeOffset? _lastFetch;

    /// <summary>Creates a verifier. Throws <see cref="RanteAppsException"/> (invalid_configuration) for bad options.</summary>
    public RanteEventVerifier(RanteEventVerifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IsGuid(options.AppId))
        {
            throw Config("AppId must be your app's Application (client) ID, a GUID.");
        }

        AppId = options.AppId.ToLowerInvariant();
        if (string.IsNullOrEmpty(options.Issuer))
        {
            throw Config("Issuer must not be empty.");
        }

        Issuer = options.Issuer;
        JwksUrl = CheckJwksUrl(options.JwksUrl);
        if (options.MaxAge <= TimeSpan.Zero || options.MaxAge > TimeSpan.FromHours(1))
        {
            throw Config("MaxAge must be more than 0 and at most 1 hour.");
        }

        if (options.ClockSkew < TimeSpan.Zero || options.ClockSkew > TimeSpan.FromMinutes(10))
        {
            throw Config("ClockSkew must be between 0 and 10 minutes.");
        }

        if (options.Timeout <= TimeSpan.Zero)
        {
            throw Config("Timeout must be positive.");
        }

        _maxAgeSeconds = options.MaxAge.TotalSeconds;
        _clockSkewSeconds = options.ClockSkew.TotalSeconds;
        _timeout = options.Timeout;
        _time = options.TimeProvider ?? throw Config("TimeProvider must not be null.");
        _http = options.HttpClient ?? SharedHttpClient;
    }

    /// <summary>Your client ID, in lower case.</summary>
    public string AppId { get; }

    /// <summary>The issuer (iss) every event must carry.</summary>
    public string Issuer { get; }

    /// <summary>The JWKS of Rante's event signing keys.</summary>
    public string JwksUrl { get; }

    /// <summary>Verifies the body of a POST from Rante (the compact JWS) and returns the event.</summary>
    /// <exception cref="RanteEventException">The event is refused: answer 400 with <see cref="ErrorBody"/>.</exception>
    public async Task<RanteEvent> VerifyAsync(string? token, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(token))
        {
            throw Request("The request body is empty.");
        }

        if (token.Length > MaxTokenLength)
        {
            throw Request("The event token is longer than 65536 characters.");
        }

        if (!JwsShape().IsMatch(token))
        {
            throw Request("The body is not a compact JWS (three base64url parts).");
        }

        var parts = token.Split('.');
        using var header = ParseObject(parts[0]) ?? throw Request("The token header is not a valid JSON object.");
        using var payload = ParseObject(parts[1]) ?? throw Request("The token payload is not a valid JSON object.");
        var signature = Base64UrlDecode(parts[2]) ?? throw Request("The token signature is not base64url.");
        CheckHeader(header.RootElement);

        var key = await GetKeyAsync(StringProperty(header.RootElement, "kid"), cancellationToken).ConfigureAwait(false);
        if (!SignatureMatches(key, token[..(parts[0].Length + 1 + parts[1].Length)], signature))
        {
            throw new RanteEventException("authentication_failed", "The token signature does not match its signing key.");
        }

        return Event(payload.RootElement);
    }

    /// <summary>The answer to an app.events.verify event, {"challenge": "..."} with its challenge, to send with status 200.</summary>
    /// <exception cref="RanteEventException">invalid_request for any other event type, or a verify event without a challenge.</exception>
    public static IReadOnlyDictionary<string, string> ChallengeResponse(RanteEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        if (evt.Type != VerifyEventType)
        {
            throw Request($"The event is not {VerifyEventType}.");
        }

        var challenge = StringProperty(evt.Data, "challenge");
        if (string.IsNullOrEmpty(challenge))
        {
            throw Request("The verify event carries no challenge.");
        }

        return new Dictionary<string, string>(StringComparer.Ordinal) { ["challenge"] = challenge };
    }

    /// <summary>The RFC 8935 body of a refusal, {"err": "...", "description": "..."}, to send with status 400.</summary>
    public static IReadOnlyDictionary<string, string> ErrorBody(RanteEventException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new Dictionary<string, string>(StringComparer.Ordinal) { ["err"] = error.Err, ["description"] = error.Description };
    }

    /// <summary>True for a JWS typ of secevent+jwt, with or without application/, in any (ASCII) case (RFC 8725).</summary>
    internal static bool IsEventType(string? typ)
    {
        if (typ is null)
        {
            return false;
        }

        var chars = typ.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            if (chars[i] is >= 'A' and <= 'Z')
            {
                chars[i] = (char)(chars[i] + ('a' - 'A'));
            }
        }

        return new string(chars) is "secevent+jwt" or "application/secevent+jwt";
    }

    // ------------------------------------------------------------------------------------------- checks

    private static void CheckHeader(JsonElement header)
    {
        foreach (var name in ForbiddenHeaderMembers)
        {
            if (header.TryGetProperty(name, out _))
            {
                throw Request($"The token header has {name}, which events never carry.");
            }
        }

        if (!IsEventType(StringProperty(header, "typ")))
        {
            throw Request("The token is not a security event token (typ secevent+jwt).");
        }

        if (StringProperty(header, "alg") != "ES256")
        {
            throw Request("The token is not signed with ES256, the only algorithm of events.");
        }
    }

    private RanteEvent Event(JsonElement claims)
    {
        if (StringProperty(claims, "iss") != Issuer)
        {
            throw new RanteEventException("invalid_issuer", "The token was not issued by Rante for app events (iss).");
        }

        if (!AudienceMatches(claims))
        {
            throw new RanteEventException("invalid_audience", "The event is for another app (aud).");
        }

        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var iat = NumericDate(claims, "iat") ?? throw Request("The token has no valid signing time (iat).");

        // The age is not extended by the clock skew: the skew only allows a signing time slightly in the future.
        if (now - iat > _maxAgeSeconds)
        {
            throw Request("The token was signed too long ago (iat).");
        }

        if (iat - now > _clockSkewSeconds)
        {
            throw Request("The token was signed in the future (iat).");
        }

        var jti = StringProperty(claims, "jti");
        if (string.IsNullOrEmpty(jti))
        {
            throw Request("The token has no event ID (jti).");
        }

        var toe = NumericDate(claims, "toe") ?? throw Request("The token has no valid time of the event (toe).");
        var tid = StringProperty(claims, "tid");
        if (!IsGuid(tid))
        {
            throw Request("The token names no valid tenant (tid).");
        }

        if (!claims.TryGetProperty("seq", out var seq) || seq.ValueKind != JsonValueKind.Number || !seq.TryGetInt64(out var sequence) || sequence < 0)
        {
            throw Request("The token has no valid sequence number (seq).");
        }

        if (!claims.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Object)
        {
            throw Request("The token does not carry exactly one event (events).");
        }

        var members = events.EnumerateObject().ToArray();
        if (members.Length != 1)
        {
            throw Request("The token does not carry exactly one event (events).");
        }

        var name = members[0].Name;
        if (!name.StartsWith(EventPrefix, StringComparison.Ordinal) || name.Length == EventPrefix.Length)
        {
            throw Request($"The event is not a Rante app event ({EventPrefix}...).");
        }

        var data = members[0].Value;
        if (data.ValueKind != JsonValueKind.Object)
        {
            throw Request("The event data is not a JSON object.");
        }

        return new RanteEvent
        {
            Id = jti,
            Type = name[EventPrefix.Length..],
            TenantId = tid!.ToLowerInvariant(),
            Sequence = sequence,
            IssuedAt = FromUnixSeconds(iat),
            OccurredAt = FromUnixSeconds(toe),
            Data = data.Clone(),
        };
    }

    private bool AudienceMatches(JsonElement claims)
    {
        if (!claims.TryGetProperty("aud", out var aud))
        {
            return false;
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            return string.Equals(aud.GetString(), AppId, StringComparison.OrdinalIgnoreCase);
        }

        return aud.ValueKind == JsonValueKind.Array && aud.EnumerateArray()
            .Any(a => a.ValueKind == JsonValueKind.String && string.Equals(a.GetString(), AppId, StringComparison.OrdinalIgnoreCase));
    }

    private static bool SignatureMatches(ECParameters key, string signingInput, byte[] signature)
    {
        if (signature.Length != 64)
        {
            return false;
        }

        try
        {
            using var ecdsa = ECDsa.Create(key);
            return ecdsa.VerifyData(Encoding.ASCII.GetBytes(signingInput), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    // ------------------------------------------------------------------------------------------- keys

    private sealed record KeySet(Dictionary<string, ECParameters> Keys, DateTimeOffset FetchedAt);

    private async Task<ECParameters> GetKeyAsync(string? kid, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(kid))
        {
            throw Key("The token names no signing key (kid).");
        }

        var keys = _keys;
        if (keys is not null && _time.GetUtcNow() - keys.FetchedAt < KeysMaxAge && keys.Keys.TryGetValue(kid, out var cached))
        {
            return cached;
        }

        await _refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            keys = _keys;
            var now = _time.GetUtcNow();
            var fresh = keys is not null && now - keys.FetchedAt < KeysMaxAge;
            if (fresh && keys!.Keys.TryGetValue(kid, out var key))
            {
                return key;
            }

            // Fetched again when the keys are 10 minutes old, and for an unknown kid at most once per 30 seconds. A failed
            // fetch keeps the previous keys; the next call fetches again.
            if (!fresh || _lastFetch is null || now - _lastFetch.Value >= KeysCooldown)
            {
                _lastFetch = now;
                try
                {
                    keys = await FetchKeysAsync(now, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (!(e is OperationCanceledException && cancellationToken.IsCancellationRequested))
                {
                    throw Key("Rante's event signing keys could not be fetched.", e);
                }

                _keys = keys;
            }

            return keys!.Keys.TryGetValue(kid, out var found) ? found : throw Key("No key of Rante's event signing keys has the token's kid.");
        }
        finally
        {
            _refresh.Release();
        }
    }

    private async Task<KeySet> FetchKeysAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        using var request = new HttpRequestMessage(HttpMethod.Get, JwksUrl);
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Rante's event signing keys answered {(int)response.StatusCode}.");
        }

        var json = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("keys", out var list) ||
            list.ValueKind != JsonValueKind.Array)
        {
            throw new JsonException("Rante's event signing keys are not a JWKS.");
        }

        var keys = new Dictionary<string, ECParameters>(StringComparer.Ordinal);
        foreach (var jwk in list.EnumerateArray())
        {
            if (TryReadKey(jwk, out var kid, out var key))
            {
                keys.TryAdd(kid, key);
            }
        }

        return new KeySet(keys, now);
    }

    /// <summary>Reads an EC P-256 signing key with a kid: the only keys that check ES256. Every other key is ignored.</summary>
    private static bool TryReadKey(JsonElement jwk, out string kid, out ECParameters key)
    {
        kid = string.Empty;
        key = default;
        if (jwk.ValueKind != JsonValueKind.Object || StringProperty(jwk, "kty") != "EC" || StringProperty(jwk, "crv") != "P-256")
        {
            return false;
        }

        if ((jwk.TryGetProperty("alg", out _) && StringProperty(jwk, "alg") != "ES256") ||
            (jwk.TryGetProperty("use", out _) && StringProperty(jwk, "use") != "sig"))
        {
            return false;
        }

        var id = StringProperty(jwk, "kid");
        var x = Base64UrlDecode(StringProperty(jwk, "x"));
        var y = Base64UrlDecode(StringProperty(jwk, "y"));
        if (string.IsNullOrEmpty(id) || x is not { Length: 32 } || y is not { Length: 32 })
        {
            return false;
        }

        var parameters = new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } };
        try
        {
            ECDsa.Create(parameters).Dispose(); // refuses a point that is not on the curve
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            return false;
        }

        kid = id;
        key = parameters;
        return true;
    }

    // ------------------------------------------------------------------------------------------- helpers

    [GeneratedRegex(@"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex JwsShape();

    private static RanteEventException Request(string description) => new("invalid_request", description);

    private static RanteEventException Key(string description, Exception? inner = null) => new("invalid_key", description, inner);

    private static RanteAppsException Config(string message) => new("invalid_configuration", message);

    private static bool IsGuid(string? value) => value is { Length: 36 } && Guid.TryParseExact(value, "D", out _);

    private static string? StringProperty(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static double? NumericDate(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var seconds) &&
        seconds >= 0 && seconds <= MaxNumericDate
            ? seconds
            : null;

    private static DateTimeOffset FromUnixSeconds(double seconds) => DateTimeOffset.FromUnixTimeMilliseconds((long)(seconds * 1000));

    /// <summary>Decodes one base64url part that holds a UTF-8 JSON object; null when it does not.</summary>
    private static JsonDocument? ParseObject(string part)
    {
        var bytes = Base64UrlDecode(part);
        if (bytes is null)
        {
            return null;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(StrictUtf8.GetString(bytes));
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            return null;
        }

        if (document.RootElement.ValueKind == JsonValueKind.Object && IsWellFormed(document.RootElement))
        {
            return document;
        }

        document.Dispose();
        return null;
    }

    /// <summary>
    /// False when the object repeats a member (JSON parsers disagree on which value wins) or holds a string that cannot
    /// be read (an escaped lone surrogate), so that no later read throws.
    /// </summary>
    private static bool IsWellFormed(JsonElement root)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var property in root.EnumerateObject())
            {
                if (!names.Add(property.Name) || !IsReadable(property.Value))
                {
                    return false;
                }
            }

            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsReadable(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                _ = element.GetString();
                return true;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (!IsReadable(item))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    _ = property.Name;
                    if (!IsReadable(property.Value))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return true;
        }
    }

    /// <summary>Decodes unpadded base64url; null when the text is not base64url.</summary>
    private static byte[]? Base64UrlDecode(string? text)
    {
        if (text is null || text.Length % 4 == 1)
        {
            return null;
        }

        foreach (var c in text)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
            {
                return null;
            }
        }

        var base64 = new StringBuilder(text, text.Length + 3).Replace('-', '+').Replace('_', '/');
        base64.Append('=', (4 - (text.Length % 4)) % 4);
        try
        {
            return Convert.FromBase64String(base64.ToString());
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string CheckJwksUrl(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            throw Config("JwksUrl must be an absolute URL.");
        }

        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && LocalHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase)))
        {
            throw Config("JwksUrl must use https (http is accepted only for localhost, for tests).");
        }

        return uri.AbsoluteUri;
    }
}
