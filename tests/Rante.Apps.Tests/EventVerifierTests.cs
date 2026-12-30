using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Rante.Apps.Tests;

public sealed class EventVerifierTests
{
    // ec-2 is published later, by the key cache test.
    private readonly LocalEventKeys _keys = new(publishSecond: false);
    private readonly ManualTime _time = new(DateTimeOffset.UtcNow);

    private RanteEventVerifier Verifier() => new(new RanteEventVerifierOptions
    {
        AppId = EventCases.AppId,
        Issuer = EventCases.Issuer,
        JwksUrl = LocalEventKeys.JwksUrl,
        HttpClient = _keys.Client(),
        TimeProvider = _time,
    });

    private string Token(JsonObject? testCase = null) =>
        EventCases.BuildToken(testCase ?? new JsonObject(), _keys, _time.GetUtcNow().ToUnixTimeSeconds());

    private static async Task<string> ErrOf(Task<RanteEvent> verifying) =>
        (await Assert.ThrowsAsync<RanteEventException>(() => verifying)).Err;

    private static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json"),
    };

    public static IEnumerable<object[]> BadOptions() =>
    [
        [new RanteEventVerifierOptions { AppId = "contoso-app" }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, JwksUrl = "http://keys.example.com/keys" }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, JwksUrl = "keys" }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, Issuer = "" }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, MaxAge = TimeSpan.Zero }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, MaxAge = TimeSpan.FromHours(2) }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, ClockSkew = TimeSpan.FromSeconds(-1) }],
        [new RanteEventVerifierOptions { AppId = EventCases.AppId, Timeout = TimeSpan.Zero }],
    ];

    [Theory]
    [MemberData(nameof(BadOptions))]
    public void TheOptionsAreChecked(RanteEventVerifierOptions options)
    {
        var error = Assert.Throws<RanteAppsException>(() => new RanteEventVerifier(options));
        Assert.Equal("invalid_configuration", error.Code);
    }

    [Fact]
    public void DefaultsAreNormalized()
    {
        var verifier = new RanteEventVerifier(new RanteEventVerifierOptions { AppId = EventCases.AppId.ToUpperInvariant() });
        Assert.Equal(EventCases.AppId, verifier.AppId);
        Assert.Equal("https://api.rante.com/api/v1/app-events/keys", verifier.JwksUrl);
        Assert.Equal("https://api.rante.com/app-events", verifier.Issuer);
        Assert.Equal(RanteApps.DefaultEventJwksUrl, verifier.JwksUrl);
        Assert.Equal(RanteApps.DefaultEventIssuer, verifier.Issuer);
        Assert.Equal("http://localhost:8787/keys",
            new RanteEventVerifier(new RanteEventVerifierOptions { AppId = EventCases.AppId, JwksUrl = "http://localhost:8787/keys" }).JwksUrl);
    }

    [Fact]
    public async Task KeysAreKeptTenMinutesAndAnUnknownKidRefetchesAtMostOncePer30Seconds()
    {
        var verifier = Verifier();
        var start = _time.Now;
        void At(int seconds) => _time.Now = start.AddSeconds(seconds);

        // Concurrent first calls fetch once.
        await Task.WhenAll(verifier.VerifyAsync(Token()), verifier.VerifyAsync(Token()));
        Assert.Equal(1, _keys.JwksCount);

        // ec-2 is not published yet; once it is, the keys are not fetched again until 30 s after the last fetch.
        var second = () => Token(new JsonObject { ["sign"] = "es256-second" });
        At(1);
        Assert.Equal("invalid_key", await ErrOf(verifier.VerifyAsync(second())));
        _keys.PublishSecondKey();
        At(29);
        Assert.Equal("invalid_key", await ErrOf(verifier.VerifyAsync(second())));
        Assert.Equal(1, _keys.JwksCount);
        At(30);
        Assert.Equal("app.uninstalled", (await verifier.VerifyAsync(second())).Type);
        Assert.Equal(2, _keys.JwksCount);

        // A kid that is in no JWKS: one fetch per 30 s at most.
        var unknown = () => Token(new JsonObject { ["header"] = new JsonObject { ["kid"] = "key-unknown" } });
        foreach (var seconds in new[] { 30, 45, 59 })
        {
            At(seconds);
            Assert.Equal("invalid_key", await ErrOf(verifier.VerifyAsync(unknown())));
        }

        Assert.Equal(2, _keys.JwksCount);
        At(60);
        Assert.Equal("invalid_key", await ErrOf(verifier.VerifyAsync(unknown())));
        Assert.Equal(3, _keys.JwksCount);

        // The keys fetched at 60 s are used for 10 minutes, then fetched again.
        At(659);
        await verifier.VerifyAsync(Token());
        Assert.Equal(3, _keys.JwksCount);
        At(660);
        await verifier.VerifyAsync(Token());
        Assert.Equal(4, _keys.JwksCount);
    }

    [Fact]
    public async Task AKeyFetchThatFailsIsInvalidKeyForThatCallOnly()
    {
        var verifier = Verifier();
        var failures = new Func<HttpRequestMessage, HttpResponseMessage>[]
        {
            _ => throw new HttpRequestException("down"),
            _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
            _ => Json("<html></html>"),
            _ => Json("{\"keys\":\"none\"}"),
        };
        foreach (var failure in failures)
        {
            _keys.Override = failure;
            Assert.Equal("invalid_key", await ErrOf(verifier.VerifyAsync(Token())));
        }

        _keys.Override = null;
        Assert.Equal("app.uninstalled", (await verifier.VerifyAsync(Token())).Type);
    }

    [Theory]
    [InlineData("use", "enc")]
    [InlineData("alg", "ES384")]
    [InlineData("crv", "P-384")]
    [InlineData("kty", "OKP")]
    [InlineData("x", "AAAA")]
    public async Task OnlyEcP256SigningKeysAreUsed(string member, string value)
    {
        var jwk = _keys.FirstKeyJwk();
        jwk[member] = value;
        var json = JsonSerializer.Serialize(new Dictionary<string, object> { ["keys"] = new[] { jwk } });
        _keys.Override = _ => Json(json);
        Assert.Equal("invalid_key", await ErrOf(Verifier().VerifyAsync(Token())));
    }

    [Fact]
    public async Task MalformedBodiesAreInvalidRequest()
    {
        static string B64(string text) => Base64UrlEncoder.Encode(text);
        var bodies = new[]
        {
            null,
            "",
            "a.b.c",
            $"{B64("[]")}.{B64("{}")}.",
            $"{B64("{\"alg\":\"ES256\"}")}.{B64("[1]")}.",
            $"{Base64UrlEncoder.Encode(new byte[] { 0xFF, 0xFE })}.{B64("{}")}.", // not UTF-8
            $"{B64("{}")}.{B64("{}")}.a", // a signature of one character
            // A kid holding an escaped lone surrogate, which .NET cannot read as a string.
            $"{B64("{\"alg\":\"ES256\",\"typ\":\"secevent+jwt\",\"kid\":\"\\ud800\"}")}.{B64("{}")}.",
            // A repeated header member (JSON parsers disagree on which value wins); without it this would be invalid_key.
            $"{B64("{\"alg\":\"ES256\",\"alg\":\"ES256\",\"typ\":\"secevent+jwt\",\"kid\":\"key-unknown\"}")}.{B64("{}")}.",
        };
        var verifier = Verifier();
        foreach (var body in bodies)
        {
            Assert.True("invalid_request" == await ErrOf(verifier.VerifyAsync(body)), body ?? "null");
        }
    }

    [Fact]
    public async Task TheChallengeHelperAnswersVerifyEventsOnly()
    {
        var verifier = Verifier();
        Task<RanteEvent> VerifyEvent(JsonObject data) => verifier.VerifyAsync(Token(new JsonObject
        {
            ["claims"] = new JsonObject
            {
                ["seq"] = 0,
                ["events"] = new JsonObject { ["urn:rante:app-events:app.events.verify"] = data },
            },
        }));

        var answer = RanteEventVerifier.ChallengeResponse(await VerifyEvent(new JsonObject { ["challenge"] = "q3mJ9xV2bN8kL5pR" }));
        Assert.Equal("q3mJ9xV2bN8kL5pR", Assert.Single(answer).Value);
        Assert.Equal("{\"challenge\":\"q3mJ9xV2bN8kL5pR\"}", JsonSerializer.Serialize(answer));

        foreach (var data in new[] { new JsonObject(), new JsonObject { ["challenge"] = "" }, new JsonObject { ["challenge"] = 7 } })
        {
            var evt = await VerifyEvent(data);
            Assert.Equal("invalid_request", Assert.Throws<RanteEventException>(() => RanteEventVerifier.ChallengeResponse(evt)).Err);
        }

        var other = await verifier.VerifyAsync(Token());
        Assert.Equal("invalid_request", Assert.Throws<RanteEventException>(() => RanteEventVerifier.ChallengeResponse(other)).Err);
    }

    [Fact]
    public async Task ErrorsBecomeTheRfc8935Body()
    {
        var error = await Assert.ThrowsAsync<RanteEventException>(() => Verifier().VerifyAsync("not-a-token"));
        Assert.Equal(400, error.Status);
        Assert.Equal(error.Message, error.Description);
        var body = RanteEventVerifier.ErrorBody(error);
        Assert.Equal("invalid_request", body["err"]);
        Assert.Equal(error.Description, body["description"]);
        Assert.Equal(2, body.Count);
    }

    [Fact]
    public async Task TheEventCarriesItsClaims()
    {
        var evt = await Verifier().VerifyAsync(Token());
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        Assert.Equal("6f1c2b8e-3d4a-4c5b-9e6f-7a8b9c0d1e2f", evt.Id);
        Assert.Equal(EventCases.TenantId, evt.TenantId);
        Assert.Equal(48213, evt.Sequence);
        Assert.Equal(now, evt.IssuedAt.ToUnixTimeSeconds());
        Assert.Equal(now - 5, evt.OccurredAt.ToUnixTimeSeconds());
        Assert.Equal("2027-01-29T13:34:15Z", evt.Data.GetProperty("appData").GetProperty("purgeAfter").GetString());
    }

    /// <summary>A clock the test sets.</summary>
    private sealed class ManualTime : TimeProvider
    {
        public ManualTime(DateTimeOffset now)
        {
            Now = now;
        }

        public DateTimeOffset Now { get; set; }

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
