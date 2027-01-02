using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.Tokens;

namespace Rante.Apps.Tests;

/// <summary>
/// A stand-in for Rante's event key publishing that answers in process (no network): the JWKS, with keys generated for
/// the run, plus a signer that builds the tokens of conformance/events.json.
/// </summary>
public sealed class LocalEventKeys : HttpMessageHandler
{
    public const string JwksUrl = "https://app-events.test/keys";

    private readonly ECDsa _ec1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _ec2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly RSA _rsa1 = RSA.Create(2048);
    private readonly List<Dictionary<string, string>> _published;

    /// <summary>Publishes ec-1, ec-2 (unless publishSecond is false) and rsa-1.</summary>
    public LocalEventKeys(bool publishSecond = true)
    {
        Kid = Thumbprint(_ec1);
        Kid2 = Thumbprint(_ec2);
        _published = [EcJwk(_ec1, Kid), RsaJwk(_rsa1, "rsa-1")];
        if (publishSecond)
        {
            _published.Insert(1, EcJwk(_ec2, Kid2));
        }
    }

    /// <summary>ec-1's kid: its RFC 7638 thumbprint.</summary>
    public string Kid { get; }

    /// <summary>ec-2's kid: its RFC 7638 thumbprint.</summary>
    public string Kid2 { get; }

    public int JwksCount { get; private set; }

    /// <summary>When set, answers every request instead of the default behaviour.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage>? Override { get; set; }

    public HttpClient Client() => new(this, disposeHandler: false);

    public void PublishSecondKey()
    {
        lock (_published)
        {
            _published.Add(EcJwk(_ec2, Kid2));
        }
    }

    /// <summary>ec-1's JWKS entry, for tests that publish a changed copy.</summary>
    public Dictionary<string, string> FirstKeyJwk() => EcJwk(_ec1, Kid);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Override is not null)
        {
            return Task.FromResult(Override(request));
        }

        if (request.RequestUri!.AbsoluteUri != JwksUrl)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        JwksCount++;
        string json;
        lock (_published)
        {
            json = JsonSerializer.Serialize(new Dictionary<string, object> { ["keys"] = _published.ToArray() });
        }

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        });
    }

    private static Dictionary<string, string> EcJwk(ECDsa ec, string kid)
    {
        var p = ec.ExportParameters(false);
        return new() { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = Base64UrlEncoder.Encode(p.Q.X), ["y"] = Base64UrlEncoder.Encode(p.Q.Y), ["kid"] = kid, ["alg"] = "ES256", ["use"] = "sig" };
    }

    private static Dictionary<string, string> RsaJwk(RSA rsa, string kid)
    {
        var p = rsa.ExportParameters(false);
        return new() { ["kty"] = "RSA", ["n"] = Base64UrlEncoder.Encode(p.Modulus), ["e"] = Base64UrlEncoder.Encode(p.Exponent), ["kid"] = kid, ["alg"] = "RS256", ["use"] = "sig" };
    }

    /// <summary>The RFC 7638 thumbprint of an EC public key: SHA-256 of its required members in lexicographic order.</summary>
    private static string Thumbprint(ECDsa ec)
    {
        var p = ec.ExportParameters(false);
        var members = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{Base64UrlEncoder.Encode(p.Q.X)}\",\"y\":\"{Base64UrlEncoder.Encode(p.Q.Y)}\"}}";
        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(members)));
    }

    /// <summary>Signs header + claims. how: es256 | es256-second | other-key | rs256 | hs256-public-key | none.</summary>
    public string Token(JsonObject header, JsonObject claims, string how = "es256")
    {
        var head = (JsonObject)header.DeepClone();
        switch (how)
        {
            case "es256-second":
                head["kid"] = Kid2;
                break;
            case "rs256":
                head["alg"] = "RS256";
                head["kid"] = "rsa-1";
                break;
            case "hs256-public-key":
                head["alg"] = "HS256";
                break;
            case "none":
                head["alg"] = "none";
                break;
        }

        var input = Base64UrlEncoder.Encode(head.ToJsonString()) + "." + Base64UrlEncoder.Encode(claims.ToJsonString());
        var data = Encoding.ASCII.GetBytes(input);
        byte[] signature = how switch
        {
            "none" => [],
            "es256-second" => _ec2.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
            "other-key" => _other.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
            "rs256" => _rsa1.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "hs256-public-key" => HMACSHA256.HashData(Encoding.ASCII.GetBytes(_ec1.ExportSubjectPublicKeyInfoPem()), data),
            _ => _ec1.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        };
        return input + "." + Base64UrlEncoder.Encode(signature);
    }
}

/// <summary>conformance/events.json, a copy of rante-apps-sdk/conformance/events.json.</summary>
public static class EventCases
{
    public static readonly JsonObject Document = (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "conformance", "events.json")))!;

    public static string AppId => (string)Document["appId"]!;

    public static string TenantId => (string)Document["tenantId"]!;

    public static string Issuer => (string)Document["issuer"]!;

    public static JsonObject Case(string name) =>
        (JsonObject)Document["cases"]!.AsArray().First(c => (string)c!["name"]! == name)!;

    /// <summary>Replaces the placeholders of conformance/events.json (see its description).</summary>
    public static JsonNode? Resolve(JsonNode? node, LocalEventKeys keys, long now)
    {
        switch (node)
        {
            case JsonValue value when value.TryGetValue<string>(out var text):
                var m = Regex.Match(text, @"^\$now([+-]\d+)?$");
                if (m.Success)
                {
                    return JsonValue.Create(now + (m.Groups[1].Success ? long.Parse(m.Groups[1].Value) : 0));
                }

                return JsonValue.Create(text
                    .Replace("$APPID", AppId.ToUpperInvariant())
                    .Replace("$appId", AppId)
                    .Replace("$tenantId", TenantId)
                    .Replace("$issuer", Issuer)
                    .Replace("$kid2", keys.Kid2)
                    .Replace("$kid", keys.Kid));
            case JsonArray array:
                return new JsonArray(array.Select(item => Resolve(item, keys, now)).ToArray());
            case JsonObject obj:
                var result = new JsonObject();
                foreach (var (key, child) in obj)
                {
                    result[key] = Resolve(child, keys, now);
                }

                return result;
            default:
                return node?.DeepClone();
        }
    }

    /// <summary>Builds the token of one conformance case (or of a test's own case, with the same members).</summary>
    public static string BuildToken(JsonObject testCase, LocalEventKeys keys, long now)
    {
        if (testCase["raw"] is JsonNode raw)
        {
            return (string)raw!;
        }

        var header = Merge((JsonObject)Resolve(Document["header"], keys, now)!, testCase["header"] as JsonObject, keys, now);
        var claims = Merge((JsonObject)Resolve(Document["claims"], keys, now)!, testCase["claims"] as JsonObject, keys, now);
        if (testCase["pad"] is JsonNode pad)
        {
            claims["pad"] = new string('a', (int)pad);
        }

        var token = keys.Token(header, claims, (string?)testCase["sign"] ?? "es256");
        if (testCase["tamper"] is JsonValue tamper && tamper.GetValue<bool>())
        {
            var parts = token.Split('.');
            var changed = (JsonObject)claims.DeepClone();
            changed["seq"] = 1;
            parts[1] = Base64UrlEncoder.Encode(changed.ToJsonString());
            token = string.Join('.', parts);
        }

        return token;
    }

    /// <summary>Sets every member of changes on target; a null member removes it.</summary>
    private static JsonObject Merge(JsonObject target, JsonObject? changes, LocalEventKeys keys, long now)
    {
        if (changes is not null)
        {
            foreach (var (key, value) in (JsonObject)Resolve(changes, keys, now)!)
            {
                if (value is null)
                {
                    target.Remove(key);
                }
                else
                {
                    target[key] = value.DeepClone();
                }
            }
        }

        return target;
    }
}
