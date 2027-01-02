using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Rante.Apps.Tests;

/// <summary>
/// Runs conformance/events.json (a copy of rante-apps-sdk/conformance/events.json): the lifecycle event cases every
/// Rante Apps server SDK passes, in every language.
/// </summary>
public sealed class EventConformanceTests : IClassFixture<EventConformanceTests.Fixture>
{
    private readonly Fixture _fixture;

    public EventConformanceTests(Fixture fixture)
    {
        _fixture = fixture;
    }

    public static IEnumerable<object[]> CaseNames() =>
        EventCases.Document["cases"]!.AsArray().Select(c => new object[] { (string)c!["name"]! });

    [Theory]
    [MemberData(nameof(CaseNames))]
    public async Task Case(string name)
    {
        var testCase = EventCases.Case(name);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var keys = _fixture.Keys;
        var verifier = _fixture.Shared;
        if (testCase["options"] is JsonObject options)
        {
            var resolved = (JsonObject)EventCases.Resolve(options, keys, now)!;
            verifier = new RanteEventVerifier(new RanteEventVerifierOptions
            {
                AppId = (string?)resolved["appId"] ?? EventCases.AppId,
                Issuer = (string?)resolved["issuer"] ?? EventCases.Issuer,
                JwksUrl = LocalEventKeys.JwksUrl,
                HttpClient = keys.Client(),
                MaxAge = resolved["maxAgeSeconds"] is JsonNode maxAge ? TimeSpan.FromSeconds((int)maxAge) : TimeSpan.FromMinutes(5),
                ClockSkew = resolved["clockSkewSeconds"] is JsonNode skew ? TimeSpan.FromSeconds((int)skew) : TimeSpan.FromSeconds(60),
            });
        }

        var token = EventCases.BuildToken(testCase, keys, now);
        var expect = (string?)testCase["expect"];
        if (expect is null)
        {
            var evt = await verifier.VerifyAsync(token);
            if (testCase["event"] is JsonObject expected)
            {
                foreach (var (field, value) in (JsonObject)EventCases.Resolve(expected, keys, now)!)
                {
                    switch (field)
                    {
                        case "id":
                            Assert.Equal((string?)value, evt.Id);
                            break;
                        case "type":
                            Assert.Equal((string?)value, evt.Type);
                            break;
                        case "tenantId":
                            Assert.Equal((string?)value, evt.TenantId);
                            break;
                        case "sequence":
                            Assert.Equal((long)value!, evt.Sequence);
                            break;
                        case "occurredAt":
                            Assert.Equal((long)value!, evt.OccurredAt.ToUnixTimeSeconds());
                            break;
                        case "issuedAt":
                            break; // not compared
                        case "data":
                            Assert.True(JsonNode.DeepEquals(value, JsonNode.Parse(evt.Data.GetRawText())), $"data: {evt.Data.GetRawText()}");
                            break;
                        default:
                            Assert.Fail($"events.json names an unknown event field: {field}");
                            break;
                    }
                }
            }

            if (testCase["challengeResponse"] is JsonObject expectedResponse)
            {
                var response = JsonSerializer.SerializeToNode(RanteEventVerifier.ChallengeResponse(evt));
                Assert.True(JsonNode.DeepEquals(EventCases.Resolve(expectedResponse, keys, now), response), response?.ToJsonString());
            }
        }
        else
        {
            var error = await Assert.ThrowsAsync<RanteEventException>(() => verifier.VerifyAsync(token));
            Assert.True(error.Err == expect, $"expected {expect}, got {error.Err}: {error.Message}");
        }
    }

    public sealed class Fixture
    {
        public Fixture()
        {
            Keys = new LocalEventKeys();
            Shared = new RanteEventVerifier(new RanteEventVerifierOptions
            {
                AppId = EventCases.AppId,
                Issuer = EventCases.Issuer,
                JwksUrl = LocalEventKeys.JwksUrl,
                HttpClient = Keys.Client(),
            });
        }

        public LocalEventKeys Keys { get; }

        public RanteEventVerifier Shared { get; }
    }
}
