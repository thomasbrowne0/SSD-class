namespace VulnTracker.Data;

// FIND-07: two related findings, e.g. the same problem reported twice or problems with the same root cause.
// One row per pair. It is shown on both findings.
public class FindingLink
{
    public int Id { get; set; }

    public int FindingId { get; set; }

    public int RelatedFindingId { get; set; }

    public LinkType Type { get; set; }
}

public enum LinkType
{
    Duplicate,
    SharedRootCause,
}
