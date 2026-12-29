using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Rante.Apps.Packaging.Tests;

/// <summary>
/// The codes and messages of the hosted-app data rules (2026-12-28), which conformance/manifests.json cannot carry (its
/// cases compare fields only): the nine data permissions and their labels, permission_not_available for any other graph:
/// permission, and connect_host_not_allowed for a connect origin on rante.com or one of its subdomains.
/// </summary>
public sealed class ManifestRuleTests
{
    private const string ConnectMessage = "Rante's own addresses can't be in connect; call Rante through the host bridge.";

    private static IReadOnlyList<RantePackageIssue> Validate(JsonObject manifest)
    {
        using var document = JsonDocument.Parse(manifest.ToJsonString());
        return RanteManifest.Validate(document.RootElement);
    }

    [Theory]
    [InlineData("graph:me.read", "Read the full profile of the person using it")]
    [InlineData("graph:users.read", "Read the people in your company (names, email addresses, profile fields)")]
    [InlineData("graph:groups.read", "Read your company's groups and who is in them")]
    [InlineData("graph:departments.read", "Read your company's departments and who is in them")]
    [InlineData("graph:legalentities.read", "Read your company's legal entities")]
    [InlineData("graph:drive.read", "Read files in the person's Rante Drive and in storage accounts they can open")]
    [InlineData("graph:drive.write", "Add and change files in the person's Rante Drive and in storage accounts they can change")]
    [InlineData("appdata.user", "Keep its own data for each person who uses it (up to 5 MB each)")]
    [InlineData("appdata.tenant", "Keep its own data, shared by everyone in your company who uses it (up to 50 MB)")]
    public void AcceptsEachDataPermissionWithItsLabel(string permission, string label)
    {
        Assert.Equal(label, RanteManifest.Scopes[permission]);
        Assert.Empty(Validate(Samples.Bundle(m => m["permissions"] = new JsonArray("user.read", permission))));
        var external = Samples.External();
        external["permissions"] = new JsonArray(permission);
        Assert.Empty(Validate(external));
    }

    [Theory]
    [InlineData("graph:users.write")]
    [InlineData("graph:me.write")]
    [InlineData("graph:roles.read")]
    [InlineData("graph:formsync.read")]
    [InlineData("graph:context")]
    [InlineData("graph:")]
    public void RefusesEveryOtherGraphPermissionAsNotAvailable(string permission)
    {
        var issue = Assert.Single(Validate(Samples.Bundle(m => m["permissions"] = new JsonArray("user.read", permission))));
        Assert.Equal("permission_not_available", issue.Code);
        Assert.Equal("permissions[1]", issue.Field);
        Assert.Equal($"{permission} is not available to hosted apps yet.", issue.Message);
    }

    [Theory]
    [InlineData("files.write")]
    [InlineData("Graph:me.read")]
    [InlineData("appdata.company")]
    public void LeavesOtherUnknownPermissionsManifestInvalid(string permission)
    {
        var issue = Assert.Single(Validate(Samples.Bundle(m => m["permissions"] = new JsonArray(permission))));
        Assert.Equal("manifest_invalid", issue.Code);
        Assert.Equal("permissions[0]", issue.Field);
        Assert.StartsWith("Unknown permission ", issue.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://rante.com")]
    [InlineData("https://graph.rante.com")]
    [InlineData("https://*.rante.com")]
    [InlineData("wss://live.eu.rante.com:8443")]
    [InlineData("https://xn--bcher-kva.rante.com")]
    public void RefusesConnectOriginsOnRanteHosts(string origin)
    {
        var issue = Assert.Single(Validate(Samples.Bundle(m => m["connect"] = new JsonArray("https://api.example.com", origin))));
        Assert.Equal("connect_host_not_allowed", issue.Code);
        Assert.Equal("connect[1]", issue.Field);
        Assert.Equal(ConnectMessage, issue.Message);
    }

    [Theory]
    [InlineData("https://notrante.com")]
    [InlineData("https://rante.com.example.com")]
    [InlineData("https://rante.co")]
    [InlineData("https://xn--rante-com.example")]
    public void AcceptsConnectOriginsThatOnlyLookLikeRante(string origin)
    {
        Assert.Empty(Validate(Samples.Bundle(m => m["connect"] = new JsonArray(origin))));
    }

    [Fact]
    public void AnUpperCaseRanteOriginIsRefusedAsNotAnOrigin()
    {
        var issue = Assert.Single(Validate(Samples.Bundle(m => m["connect"] = new JsonArray("https://API.Rante.com"))));
        Assert.Equal("manifest_invalid", issue.Code);
        Assert.Equal("connect[0]", issue.Field);
    }

    [Fact]
    public void APackageAnswersTheNewCodes()
    {
        var notAvailable = RantePackage.Validate(Samples.ZipWith(Samples.Bundle(m => m["permissions"] = new JsonArray("graph:roles.write"))));
        Assert.Equal(new[] { "permission_not_available" }, notAvailable.Errors.Select(e => e.Code));
        Assert.Equal("manifest.json", notAvailable.Errors[0].Path);

        var ranteHost = RantePackage.Validate(Samples.ZipWith(Samples.Bundle(m => m["connect"] = new JsonArray("https://api.rante.com"))));
        Assert.Equal(new[] { "connect_host_not_allowed" }, ranteHost.Errors.Select(e => e.Code));

        var data = RantePackage.Validate(Samples.ZipWith(Samples.Bundle(m => m["permissions"] = new JsonArray("graph:drive.write", "appdata.user"))));
        Assert.True(data.IsValid);
    }
}
