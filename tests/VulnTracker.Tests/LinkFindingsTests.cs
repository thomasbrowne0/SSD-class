using System.Net;
using VulnTracker.Data;

namespace VulnTracker.Tests;

// FIND-07: link related findings (duplicates, shared root cause).
[Collection(AppCollection.Name)]
public class LinkFindingsTests(TestAppFactory factory)
{
    private static Dictionary<string, string> LinkFields(int relatedId, LinkType type = LinkType.Duplicate) => new()
    {
        ["Input.RelatedFindingId"] = relatedId.ToString(),
        ["Input.Type"] = type.ToString(),
    };

    [Fact]
    public async Task Analyst_can_link_a_duplicate()
    {
        var finding = await factory.AddFinding();
        var duplicate = await factory.AddFinding();

        var response = await factory.CreateClientAs("analyst", "analyst")
            .SubmitFormAsync($"/Findings/Link/{finding.Id}", LinkFields(duplicate.Id));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var link = Assert.Single(await factory.Links(finding.Id));
        Assert.Equal(duplicate.Id, link.RelatedFindingId);
        Assert.Equal(LinkType.Duplicate, link.Type);
        // FIND-06: linking is a change too, so it is in the audit trail.
        Assert.Equal(AuditAction.Linked, Assert.Single(await factory.AuditEntries(finding.Id)).Action);
    }

    [Fact]
    public async Task Link_is_shown_on_both_findings()
    {
        var finding = await factory.AddFinding();
        var related = await factory.AddFinding();
        await factory.AddLink(finding.Id, related.Id, LinkType.SharedRootCause);
        var client = factory.CreateClientAs("pm", "pm");

        Assert.Contains(related.Title, await client.GetStringAsync($"/Findings/Details/{finding.Id}"));
        Assert.Contains(finding.Title, await client.GetStringAsync($"/Findings/Details/{related.Id}"));
    }

    [Theory]
    [InlineData("developer")]
    [InlineData("auditor")]
    public async Task Developer_and_auditor_cannot_link(string role)
    {
        var finding = await factory.AddFinding();

        var response = await factory.CreateClientAs(role, role).GetAsync($"/Findings/Link/{finding.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Link_to_itself_is_rejected()
    {
        var finding = await factory.AddFinding();

        var response = await factory.CreateClientAs("analyst", "analyst")
            .SubmitFormAsync($"/Findings/Link/{finding.Id}", LinkFields(finding.Id));

        // Form is shown again instead of redirecting.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(await factory.Links(finding.Id));
    }

    [Fact]
    public async Task Developer_does_not_see_linked_findings_that_are_not_assigned_to_them()
    {
        var developerId = TestAppFactory.UniqueId("dev");
        var assigned = await factory.AddFinding(assigneeId: developerId);
        var notAssigned = await factory.AddFinding();
        await factory.AddLink(assigned.Id, notAssigned.Id);

        var html = await factory.CreateClientAs(developerId, "developer")
            .GetStringAsync($"/Findings/Details/{assigned.Id}");

        Assert.DoesNotContain(notAssigned.Title, html);
    }
}
