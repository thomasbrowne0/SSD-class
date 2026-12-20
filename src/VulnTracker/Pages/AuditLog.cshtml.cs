using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using VulnTracker.Authorization;
using VulnTracker.Data;

namespace VulnTracker.Pages;

// AUDIT-02: PMs and Auditors can read the audit trail. Read-only: no page changes or deletes entries.
[Authorize(Policy = Policies.ReadAuditLog)]
public class AuditLogModel(AppDbContext db) : PageModel
{
    public List<AuditEntry> Entries { get; private set; } = [];

    public async Task OnGetAsync()
    {
        // Newest first. Id breaks ties between entries saved in the same moment.
        Entries = await db.AuditEntries
            .OrderByDescending(a => a.Timestamp)
            .ThenByDescending(a => a.Id)
            .ToListAsync();
    }
}
