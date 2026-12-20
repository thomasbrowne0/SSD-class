using System.Net;
using System.Text.Json;

namespace VulnTracker.Tests;

// FR-RPT-02: JSON report for a time period or an asset.
[Collection(AppCollection.Name)]
public class ExportTests(TestAppFactory factory)
{
    // Ids of the findings in the exported report.
    private static async Task<List<int>> ExportedIds(HttpClient client, string query)
    {
        using var report = JsonDocument.Parse(await client.GetStringAsync($"/Export{query}"));
        return report.RootElement.GetProperty("findings").EnumerateArray()
            .Select(f => f.GetProperty("id").GetInt32())
            .ToList();
    }

    [Fact]
    public async Task Export_filters_by_asset_and_period()
    {
        var asset = TestAppFactory.UniqueId("billing-api");
        // AddFinding uses discovery date 2026-11-03.
        var match = await factory.AddFinding(asset: asset);
        await factory.AddFinding(); // other asset
        var client = factory.CreateClientAs("analyst", "analyst");

        var inPeriod = await ExportedIds(client, $"?asset={asset}&from=2026-11-01&to=2026-11-30");
        var afterPeriod = await ExportedIds(client, $"?asset={asset}&from=2026-12-01");

        Assert.Equal(match.Id, Assert.Single(inPeriod));
        Assert.Empty(afterPeriod);
    }

    [Fact]
    public async Task Developer_exports_only_their_assigned_findings()
    {
        var developerId = TestAppFactory.UniqueId("dev");
        var asset = TestAppFactory.UniqueId("mobile-app");
        var assigned = await factory.AddFinding(assigneeId: developerId, asset: asset);
        await factory.AddFinding(asset: asset); // not assigned to them

        var ids = await ExportedIds(factory.CreateClientAs(developerId, "developer"), $"?asset={asset}");

        Assert.Equal(assigned.Id, Assert.Single(ids));
    }

    [Fact]
    public async Task Export_leaves_out_description_and_reporter_email()
    {
        var asset = TestAppFactory.UniqueId("shop");
        var finding = await factory.AddFinding(asset: asset);

        var json = await factory.CreateClientAs("pm", "pm").GetStringAsync($"/Export?asset={asset}");

        Assert.Contains(finding.Title, json);
        Assert.DoesNotContain(finding.Description, json);
        Assert.DoesNotContain("description", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("reporterEmail", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Export_rejects_period_that_ends_before_it_starts()
    {
        var response = await factory.CreateClientAs("analyst", "analyst").GetAsync("/Export?from=2026-12-01&to=2026-11-01");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Export_requires_login()
    {
        var response = await factory.CreateAnonymousClient().GetAsync("/Export");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
