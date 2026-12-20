using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using VulnTracker.Authorization;
using VulnTracker.Data;

namespace VulnTracker.Pages.Findings;

// FIND-04: Analyst and PM assign a finding to a user and set a due date / SLA target.
[Authorize(Policy = Policies.AssignFinding)]
public class AssignModel(AppDbContext db) : PageModel
{
    [BindProperty]
    public AssignInput Input { get; set; } = new();

    public int Id { get; private set; }

    public string Title { get; private set; } = "";

    public SelectList UserOptions { get; private set; } = default!;

    public async Task<IActionResult> OnGetAsync(int id)
    {
        var finding = await db.Findings.FindAsync(id);
        if (finding is null)
        {
            return NotFound();
        }

        Input = new AssignInput { AssigneeId = finding.AssigneeId, DueDate = finding.DueDate };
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
        var assigneeId = string.IsNullOrEmpty(Input.AssigneeId) ? null : Input.AssigneeId;
        if (assigneeId is not null && !await db.Users.AnyAsync(u => u.Id == assigneeId))
        {
            ModelState.AddModelError("Input.AssigneeId", "Unknown user.");
        }
        if (!ModelState.IsValid)
        {
            await LoadPage(finding);
            return Page();
        }

        // FIND-06: record reassignment and due date changes. Nothing changed means no entry.
        var changes = new List<string>();
        if (finding.AssigneeId != assigneeId)
        {
            changes.Add($"Assigned to: {await UsernameOf(finding.AssigneeId)} -> {await UsernameOf(assigneeId)}");
        }
        if (finding.DueDate != Input.DueDate)
        {
            changes.Add($"Due date: {IsoDate(finding.DueDate)} -> {IsoDate(Input.DueDate)}");
        }
        if (changes.Count > 0)
        {
            db.AuditEntries.Add(AuditEntry.For(finding, User, AuditAction.Assigned, string.Join("; ", changes)));
        }

        finding.AssigneeId = assigneeId;
        finding.DueDate = Input.DueDate;
        await db.SaveChangesAsync();

        return RedirectToPage("Details", new { id });
    }

    // Same format on every server, whatever its language settings.
    private static string IsoDate(DateOnly? date) => date?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "-";

    private async Task<string> UsernameOf(string? userId) =>
        userId is null ? "-" : (await db.Users.FindAsync(userId))?.Username ?? userId;

    private async Task LoadPage(Finding finding)
    {
        Id = finding.Id;
        Title = finding.Title;
        UserOptions = new SelectList(
            await db.Users.OrderBy(u => u.Username).ToListAsync(), nameof(AppUser.Id), nameof(AppUser.Username));
    }
}
