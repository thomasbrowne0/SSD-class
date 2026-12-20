using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using VulnTracker.Authorization;
using VulnTracker.Data;

namespace VulnTracker.Pages.Findings;

[Authorize(Policy = Policies.ViewFindings)]
public class DetailsModel(AppDbContext db, IAuthorizationService authorization) : PageModel
{
    public Finding Finding { get; private set; } = default!;

    public bool CanEdit { get; private set; }

    public bool CanAssign { get; private set; }

    public bool CanLink { get; private set; }

    // FIND-07: findings linked to this one, in either direction.
    public List<RelatedFinding> Related { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(int id)
    {
        var finding = await db.Findings.Include(f => f.Assignee).FirstOrDefaultAsync(f => f.Id == id);
        if (finding is null)
        {
            return NotFound();
        }
        // Checked against this finding, not just the role (Developers only see their own).
        if (!(await authorization.AuthorizeAsync(User, finding, FindingOperations.View)).Succeeded)
        {
            return Forbid();
        }

        Finding = finding;
        CanEdit = (await authorization.AuthorizeAsync(User, finding, FindingOperations.Update)).Succeeded;
        CanAssign = (await authorization.AuthorizeAsync(User, Policies.AssignFinding)).Succeeded;
        CanLink = (await authorization.AuthorizeAsync(User, Policies.LinkFindings)).Succeeded;

        var links = await db.FindingLinks.Where(l => l.FindingId == id || l.RelatedFindingId == id).ToListAsync();
        var otherIds = links.Select(l => l.FindingId == id ? l.RelatedFindingId : l.FindingId).ToList();
        // Only findings this user may see. A Developer must not learn about findings that aren't assigned to them.
        var visible = await db.Findings.VisibleTo(User).Where(f => otherIds.Contains(f.Id)).ToListAsync();
        Related = links
            .Join(visible, l => l.FindingId == id ? l.RelatedFindingId : l.FindingId, f => f.Id,
                (l, f) => new RelatedFinding(f, l.Type))
            .ToList();
        return Page();
    }

    public record RelatedFinding(Finding Finding, LinkType Type);
}
