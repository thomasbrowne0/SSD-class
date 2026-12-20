# Security practices in our development life cycle

This is an overview of how security was handled in each phase of building VulnTracker, with links to the
details. The lecture week is in brackets.

| Phase | What we did | Details |
|---|---|---|
| Requirements (W38) | Security requirements from the OWASP Top 10 Proactive Controls (C1-C10), and abuse cases written as "As an attacker, I want to ... so that ...". Each abuse case has a mitigation and, where possible, a test. | [requirements.md](requirements.md) sections 3 and 4 |
| Design (W39) | Threat model: data flow diagram with trust boundaries, STRIDE per element, and an attack tree. Every threat has a mitigation or is marked as accepted or not yet done. | [threat-model.md](threat-model.md) |
| Implementation | Deny by default: every page needs login unless it is the public report form. Role, per-finding (ReBAC) and attribute (ABAC) rules checked on the server. Input validated, forms bound to input models, queries parameterized by EF Core, output HTML-encoded by Razor, antiforgery tokens on every form. | [requirements.md](requirements.md) section 3 |
| Identity (W41) | No passwords in the app. Login goes to Keycloak with OpenID Connect, authorization code flow, PKCE and exact redirect URIs. Brute-force lockout and a 30-minute session. | `Program.cs`, `keycloak/vulntracker-realm.json` |
| Cryptography (W44) | Finding title, description and reporter email encrypted with AES-256-GCM. Keys come from configuration, never the database. | [cryptography.md](cryptography.md) |
| Testing | 128 automated tests, including every access rule against every role and a test for each abuse case where possible. To check the tests really catch mistakes, we broke access rules on purpose and saw the tests fail. | `tests/VulnTracker.Tests` |
| SCA (W40) | Every push and pull request checks our NuGet packages, including the ones they depend on, for known vulnerabilities. | `.github/workflows/ci.yml` |
| SAST (W40) | Semgrep scans the C# source code on every push and pull request. Any finding fails the build. | `.github/workflows/ci.yml` |
| DAST (W40) | OWASP ZAP baseline scan of the running app on every push and pull request. Alerts we accept are listed with a reason. | `.github/workflows/ci.yml`, `.zap/rules.tsv` |
| Supply chain (W45, W47) | Restoring and building happen inside Docker. The image gets an SBOM (Syft) and is scanned (Grype). It is only pushed to the registry if every gate passed. | `Dockerfile`, `.github/workflows/ci.yml` |
| Deployment | The container runs as a non-root user. The app uses its own limited database account. Secrets are set with environment variables in production. | README "Configuration" |
| Code review | We reviewed and tested what Claude wrote. After the build, a Claude security review skill audited the whole project; we checked each finding against the code and fixed the three medium ones, each with a test. | [threat-model.md](threat-model.md) |
| Pentest preparation (W48) | We went through the pentest phases from the attacker's side. This found that the app used the database superuser, which we fixed. | [threat-model.md](threat-model.md) |
| Pentest and remediation (W49) | The group Vuln-App did a white-box pentest. No critical or high findings. The medium and low findings were fixed and re-tested with the same ZAP scan. | [pentest-remediation.md](pentest-remediation.md) |
| Logging (C9) | Audit trail of every change to a finding: who, what, which finding, when. Only PM and Auditor can read it. | `Data/AuditEntry.cs`, `Pages/AuditLog` |

## Known gaps

- **No branch protection.** Pull request reviews and required CI checks on `main` are a GitHub setting the repository
  owner has to turn on (threat T19). Until then, code can be pushed to `main` without a review.
- **The audit trail can be changed directly in the database.** Tamper protection is AUDIT-03, a STRETCH goal.
- **The encryption key is on the same server as the app.** Encryption protects a stolen database or backup, not a
  fully hacked app server.
