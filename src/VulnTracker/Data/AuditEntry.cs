using System.ComponentModel.DataAnnotations;
using System.Security.Claims;

namespace VulnTracker.Data;

// FIND-06 / AUDIT-01: who did what, to which finding, and when.
// Details only hold metadata (status, severity, asset, assignee, dates) and the names of changed fields,
// never the encrypted title or description, so the audit trail doesn't leak what FIND-11 protects.
public class AuditEntry
{
    public int Id { get; set; }

    // UTC.
    public DateTime Timestamp { get; set; }

    // Keycloak username, or "external reporter" for the public form.
    [MaxLength(100)]
    public required string User { get; set; }

    public int FindingId { get; set; }

    public Finding? Finding { get; set; }

    public AuditAction Action { get; set; }

    [MaxLength(1000)]
    public required string Details { get; set; }

    public const string ExternalReporter = "external reporter";

    // Added to the same SaveChanges as the change itself, so a change is never saved without its entry.
    public static AuditEntry For(Finding finding, string user, AuditAction action, string details) => new()
    {
        Timestamp = DateTime.UtcNow,
        User = user,
        Finding = finding,
        Action = action,
        Details = details,
    };

    public static AuditEntry For(Finding finding, ClaimsPrincipal user, AuditAction action, string details) =>
        For(finding, user.Identity?.Name ?? "unknown", action, details);
}

public enum AuditAction
{
    Created,
    Reported,
    Edited,
    Assigned,
    Linked,
}
