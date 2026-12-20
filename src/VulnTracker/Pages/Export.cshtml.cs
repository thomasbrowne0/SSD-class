using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using VulnTracker.Authorization;
using VulnTracker.Data;

namespace VulnTracker.Pages;

// FR-RPT-02: export a report as JSON for a time period (discovery date) and/or an asset.
[Authorize(Policy = Policies.ViewFindings)]
public class ExportModel(AppDbContext db) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public DateOnly? From { get; set; }

    [BindProperty(SupportsGet = true)]
    public DateOnly? To { get; set; }

    [BindProperty(SupportsGet = true), MaxLength(200)]
    public string? Asset { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (!ModelState.IsValid || From > To)
        {
            return BadRequest();
        }

        // Same rule as the findings list: a Developer only exports findings assigned to them.
        var query = db.Findings.VisibleTo(User);
        if (From is not null)
        {
            query = query.Where(f => f.DiscoveryDate >= From);
        }
        if (To is not null)
        {
            query = query.Where(f => f.DiscoveryDate <= To);
        }
        if (!string.IsNullOrWhiteSpace(Asset))
        {
            query = query.Where(f => f.AffectedAsset.ToLower().Contains(Asset.ToLower()));
        }

        var findings = await query
            .Include(f => f.Assignee)
            .OrderBy(f => f.DiscoveryDate)
            .ThenBy(f => f.Id)
            .ToListAsync();

        Response.Headers.ContentDisposition = "attachment; filename=\"findings-report.json\"";
        return new JsonResult(new
        {
            GeneratedAt = DateTime.UtcNow,
            GeneratedBy = User.Identity?.Name,
            From,
            To,
            Asset,
            // The file leaves the app, and with it the encryption and access control. So it only holds what a
            // report needs: no description (steps to exploit) and no reporter email (personal data, GDPR).
            Findings = findings.Select(f => new
            {
                f.Id,
                f.Title,
                f.AffectedAsset,
                Severity = f.Severity.ToString(),
                Status = f.Status.ToString(),
                Source = f.Source.ToString(),
                f.DiscoveryDate,
                Assignee = f.Assignee?.Username,
                f.DueDate,
            }),
        });
    }
}
