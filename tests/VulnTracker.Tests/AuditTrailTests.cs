using System.Net;
using VulnTracker.Data;

namespace VulnTracker.Tests;

// FIND-06 / AUDIT-01: changes to findings are recorded (who, what, which finding, when).
// AUDIT-02: only PM and Auditor can read the audit trail.
[Collection(AppCollection.Name)]
public class AuditTrailTests(TestAppFactory factory)
{
    private static Dictionary<string, string> EditFields(Finding finding, string title, string status) => new()
    {
        ["Input.Title"] = title,
        ["Input.Description"] = finding.Description,
        ["Input.AffectedAsset"] = finding.AffectedAsset,
        ["Input.Severity"] = finding.Severity.ToString(),
        ["Input.DiscoveryDate"] = "2026-11-03",
        ["Input.Status"] = status,
    };

    [Fact]
    public async Task Create_is_recorded_with_who_and_when()
    {
        var response = await factory.CreateClientAs("analyst", "analyst").SubmitFormAsync("/Findings/Create", new()
        {
            ["Input.Title"] = TestAppFactory.UniqueId("Open redirect"),
            ["Input.Description"] = "returnUrl is not checked.",
            ["Input.AffectedAsset"] = "web-frontend",
            ["Input.Severity"] = nameof(Severity.Low),
            ["Input.DiscoveryDate"] = "2026-11-02",
        });
        var id = int.Parse(response.Headers.Location!.ToString().Split('/').Last());

        var entry = Assert.Single(await factory.AuditEntries(id));
        Assert.Equal("analyst", entry.User);
        Assert.Equal(AuditAction.Created, entry.Action);
        Assert.True(DateTime.UtcNow - entry.Timestamp < TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task External_report_is_recorded_without_the_reporter_email()
    {
        var title = TestAppFactory.UniqueId("Exposed admin panel");
        await factory.CreateAnonymousClient().SubmitFormAsync("/Report", new()
        {
            ["Input.Title"] = title,
            ["Input.Description"] = "/admin is reachable without login.",
            ["Input.AffectedAsset"] = "public-website",
            ["Input.Severity"] = nameof(Severity.High),
            ["Input.ContactEmail"] = "reporter@example.test",
        });
        var finding = await factory.FindByTitle(title);

        var entry = Assert.Single(await factory.AuditEntries(finding!.Id));
        Assert.Equal(AuditEntry.ExternalReporter, entry.User);
        Assert.Equal(AuditAction.Reported, entry.Action);
        Assert.DoesNotContain("reporter@example.test", entry.Details);
    }

    [Fact]
    public async Task Edit_is_recorded_but_not_the_encrypted_text()
    {
        var finding = await factory.AddFinding();
        var newTitle = TestAppFactory.UniqueId("Renamed");

        await factory.CreateClientAs("pm", "pm").SubmitFormAsync(
            $"/Findings/Edit/{finding.Id}", EditFields(finding, newTitle, nameof(FindingStatus.Triaged)));

        var entry = Assert.Single(await factory.AuditEntries(finding.Id));
        Assert.Equal("pm", entry.User);
        Assert.Equal(AuditAction.Edited, entry.Action);
        Assert.Contains("Status: New -> Triaged", entry.Details);
        Assert.Contains("Title changed", entry.Details);
        // The title is encrypted in the findings table (FIND-11), so it must not be copied here in plain text.
        Assert.DoesNotContain(newTitle, entry.Details);
        Assert.DoesNotContain(finding.Title, entry.Details);
    }

    [Fact]
    public async Task Reassignment_is_recorded()
    {
        var finding = await factory.AddFinding();
        var developer = await factory.AddUser(TestAppFactory.UniqueId("dev"));

        await factory.CreateClientAs("analyst", "analyst").SubmitFormAsync(
            $"/Findings/Assign/{finding.Id}",
            new() { ["Input.AssigneeId"] = developer.Id, ["Input.DueDate"] = "2026-12-31" });

        var entry = Assert.Single(await factory.AuditEntries(finding.Id));
        Assert.Equal(AuditAction.Assigned, entry.Action);
        Assert.Contains($"Assigned to: - -> {developer.Username}", entry.Details);
        Assert.Contains("Due date: - -> 2026-12-31", entry.Details);
    }

    [Theory]
    [InlineData("pm", HttpStatusCode.OK)]
    [InlineData("auditor", HttpStatusCode.OK)]
    [InlineData("analyst", HttpStatusCode.Forbidden)]
    [InlineData("developer", HttpStatusCode.Forbidden)]
    public async Task Only_pm_and_auditor_can_read_audit_log(string role, HttpStatusCode expected)
    {
        var response = await factory.CreateClientAs(role, role).GetAsync("/AuditLog");

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task Audit_log_page_shows_the_change()
    {
        var finding = await factory.AddFinding();
        await factory.CreateClientAs("analyst", "analyst").SubmitFormAsync(
            $"/Findings/Edit/{finding.Id}", EditFields(finding, finding.Title, nameof(FindingStatus.InProgress)));

        var html = await factory.CreateClientAs("auditor", "auditor").GetStringAsync("/AuditLog");

        Assert.Contains($"#{finding.Id}</a>", html);
        // Razor HTML-encodes ">".
        Assert.Contains("Status: New -&gt; InProgress", html);
    }
}
