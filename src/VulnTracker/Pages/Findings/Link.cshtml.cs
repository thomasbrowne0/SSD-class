using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using VulnTracker.Authorization;
using VulnTracker.Data;

namespace VulnTracker.Pages.Findings;

// FIND-07: Analyst and PM link related findings (duplicates, shared root cause).
[Authorize(Policy = Policies.LinkFindings)]
public class LinkModel(AppDbContext db) : PageModel
{
    [BindProperty]
    public LinkInput Input { get; set; } = new();

    public int Id { get; private set; }

    public string Title { get; private set; } = "";

    public SelectList FindingOptions { get; private set; } = default!;

    public async Task<IActionResult> OnGetAsync(int id)
    {
        var finding = await db.Findings.FindAsync(id);
        if (finding is null)
        {
            return NotFound();
        }

        await LoadPage(finding);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(int id)
    {
        var finding = await db.Findings.FindAsync(id);
        if (finding is null)
        {
            return NotFound();
        }
        var relatedId = Input.RelatedFindingId;
        if (relatedId == id)
        {
            ModelState.AddModelError("Input.RelatedFindingId", "A finding can't be linked to itself.");
        }
        else if (!await db.Findings.AnyAsync(f => f.Id == relatedId))
        {
            ModelState.AddModelError("Input.RelatedFindingId", "Unknown finding.");
        }
        else if (await db.FindingLinks.AnyAsync(l =>
                     (l.FindingId == id && l.RelatedFindingId == relatedId) ||
                     (l.FindingId == relatedId && l.RelatedFindingId == id)))
        {
            ModelState.AddModelError("Input.RelatedFindingId", "These findings are already linked.");
        }
        if (!ModelState.IsValid)
        {
            await LoadPage(finding);
            return Page();
        }

        db.FindingLinks.Add(new FindingLink { FindingId = id, RelatedFindingId = relatedId, Type = Input.Type });
        db.AuditEntries.Add(AuditEntry.For(finding, User, AuditAction.Linked, $"Linked to #{relatedId} as {Input.Type}"));
        await db.SaveChangesAsync();

        return RedirectToPage("Details", new { id });
    }

    private async Task LoadPage(Finding finding)
    {
        Id = finding.Id;
        Title = finding.Title;
        var others = await db.Findings.VisibleTo(User)
            .Where(f => f.Id != finding.Id)
            .OrderByDescending(f => f.Id)
            .ToListAsync();
        FindingOptions = new SelectList(
            others.Select(f => new { f.Id, Text = $"#{f.Id} {f.Title}" }), "Id", "Text");
    }
}
