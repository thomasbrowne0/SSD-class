# Requirements (W38)

VulnTracker is a CRA-focused vulnerability tracker. This document answers the W38 questions:
functional requirements, user roles and what each may do, security requirements and abuse cases.

Source: the exam project spec (`spec.md` on Moodle). Requirement IDs are the spec's.
What we changed in the spec's requirements, and what we added, is in [section 5](#5-changes-and-additions-compared-to-the-spec).

## 1. Functional requirements

Scope for our group of three: all **MUST** requirements and most **SHOULD** requirements, since the spec expects
more SHOULDs from bigger groups. Encryption (FIND-11) is also asked for in the W44 lecture.

| ID | Requirement | Priority | Status | Where |
|---|---|---|---|---|
| AUTH-01 | Authenticate via external IdP using OIDC (Keycloak) | MUST | Built | `Program.cs`, `keycloak/vulntracker-realm.json` |
| AUTH-02 | Proper access control per user roles | MUST | Built | `Authorization/` |
| AUTH-03 | Public vulnerability reporting form with acknowledgement | MUST | Built | `Pages/Report` |
| FIND-01 | Analyst and PM create findings manually | MUST | Built | `Pages/Findings/Create` |
| FIND-02 | External reporter submits finding via form | MUST | Built | `Pages/Report` |
| FIND-04 | Analyst/PM assign finding to a user + due date / SLA | MUST | Built | `Pages/Findings/Assign` |
| FIND-05 | Filter/search by status, severity, assigned owner, affected asset | MUST | Built | `Pages/Index` |
| FR-RPT-01 | Dashboard of open findings by severity and by status | MUST | Built | `Pages/Dashboard` |
| FIND-11 | Encrypt finding details | SHOULD | Built (W44) | `Security/FieldEncryptor.cs` |
| FIND-06 | Record every state change (status, reassignment, edits) in an audit trail | SHOULD | Built | `Data/AuditEntry.cs`, written by `Pages/Findings/Create`, `Edit`, `Assign`, `Link` and `Pages/Report` |
| FIND-07 | Link related findings (duplicates, shared root cause) | SHOULD | Built | `Pages/Findings/Link`, `Data/FindingLink.cs` |
| AUDIT-01 | Log who did what, to which finding, and when | SHOULD | Built | `Data/AuditEntry.cs` |
| AUDIT-02 | PMs and Auditors can read the audit trail | SHOULD | Built | `Pages/AuditLog` |
| FR-RPT-02 | Export a report (JSON) for a time period or asset | SHOULD | Built | `Pages/Export` |
| FR-RPT-04 | Dashboard shows SLA compliance (overdue findings) | SHOULD | Built | `Pages/Dashboard` |
| AUTH-04 | PMs can change other users' roles | SHOULD | Not built, on purpose | Roles live in Keycloak, the source of truth for users. Role changes can be done in Keycloak's admin console instead of copying role management into the app. |
| FIND-03 | File attachments | SHOULD | Not built, on purpose | Uploads are a big attack surface (file type checks, size limits, malware, storage, encryption). We chose not to add it. |
| AUTH-05, FIND-08/09/10, AUDIT-03, FR-RPT-03/05 | | STRETCH | Not built | |

Finding data (spec §3): title, description, affected asset/component, severity (Critical/High/Medium/Low),
discovery date, status (New, Triaged, In Progress, Remediated, Accepted Risk), and contact email for external reporters.
The tracker also stores the intake channel (Internal/External/Scan), assignee and due date.

## 2. Roles and permissions

Roles are Keycloak realm roles. External reporters are not logged in.

| Action | Analyst | Developer | PM | Auditor | External reporter |
|---|---|---|---|---|---|
| View findings / dashboard | All | **Only assigned to them** | All | All | ✗ |
| Create finding | ✓ | ✗ | ✓ | ✗ | Via public form only |
| Edit details and status | ✓ | **Only assigned to them** | ✓ | ✗ | ✗ |
| Set status *Accepted Risk* | ✓ | ✗ | ✓ | ✗ | ✗ |
| Assign + set due date | ✓ | ✗ | ✓ | ✗ | ✗ |
| Link related findings | ✓ | ✗ | ✓ | ✗ | ✗ |
| Export report (JSON) | All | **Only assigned to them** | All | All | ✗ |
| Set SLA targets, manage roles | ✗ | ✗ | ✓ (policy defined, no page yet) | ✗ | ✗ |
| Approve public disclosure | ✗ | ✗ | ✓ (policy defined, no page yet) | ✗ | ✗ |
| Read audit log | ✗ | ✗ | ✓ | ✓ | ✗ |

A logged-in Keycloak user without one of the four roles is denied everything.

**Decisions where the spec is open:**

- **Disclosure approval: PM.** The spec only says Analyst and Developer can't approve.
- **Developers only see and edit findings assigned to them.** This is relationship-based access control (ReBAC). It follows least privilege, since the tracker is a list of unpatched vulnerabilities.
- **Only Analyst and PM can set *Accepted Risk*.** This is attribute-based access control (ABAC). Accepting a risk is a business decision, not a developer's.
- **Only Analyst and PM can link findings.** Linking duplicates is part of triage, which the spec gives to these two roles.

## 3. Security requirements

Based on the OWASP Top 10 Proactive Controls (2024), C1-C10.

| Control | Requirement for VulnTracker | Status |
|---|---|---|
| C1 Implement Access Control | Deny by default. Every page requires login unless explicitly public. Checks are done server-side per role and per finding (section 2). Rules are covered by automated tests. | Done: `Authorization/`, `AuthorizationTests.cs` |
| C2 Use Cryptography to Protect Data | Finding title, description and reporter email are encrypted at rest with AES-256-GCM. Keys are kept out of the database and git (production). | Done: [cryptography.md](cryptography.md) |
| C3 Validate all Input & Handle Exceptions | Every form has length limits, required fields and email format checks. Undefined enum values are rejected. Forms bind to input models only (no mass assignment). Output is HTML-encoded by Razor. Queries are parameterized by EF Core. | Done: `Pages/Findings/Inputs.cs`, form tests |
| C4 Address Security from the Start | Security requirements and abuse cases are written from the spec, there is a threat model, and security gates run in CI on every change. | Partly: the threat model was written after most of the code was built. [threat-model.md](threat-model.md), `ci.yml` |
| C5 Secure By Default Configurations | Fallback policy requires login. The container runs as a non-root user. Security headers (CSP, nosniff, etc.) are set. Dev ports are bound to 127.0.0.1. | Done |
| C6 Keep your Components Secure | SCA on NuGet packages, SBOM of the image, Grype scan before push. | Done: `ci.yml` |
| C7 Secure Digital Identities | No passwords in the app. Login is delegated to Keycloak with OIDC authorization code flow, PKCE, client secret and exact redirect URIs. Logout ends the Keycloak session. | Done |
| C8 Leverage Browser Security Features | CSP with `frame-ancestors 'none'` and `form-action`, `X-Content-Type-Options`, `Permissions-Policy`, COOP/COEP/CORP. Antiforgery tokens on all forms. | Done, checked by ZAP |
| C9 Implement Security Logging and Monitoring | Who did what, to which finding, and when. | Done: audit trail of every change (FIND-06, AUDIT-01), readable by PM and Auditor (AUDIT-02). It holds no encrypted text and no reporter emails. Tamper protection (AUDIT-03) is a STRETCH and not built. |
| C10 Stop Server Side Request Forgery | The app makes no outbound requests based on user input. It only calls the configured Keycloak. | Yes, by design |

## 4. Abuse cases

"As an attacker, I want to … so that …". Each has a mitigation and, where possible, a test.

| # | Abuse case | Mitigation | Test |
|---|---|---|---|
| A1 | As an **anonymous attacker**, I want to read findings through the public form or by guessing URLs, so that I learn unpatched vulnerabilities. | Public form only creates findings. Its acknowledgement shows no finding data. All other pages require login. | `Anonymous_user_cannot_read_findings`, `Index_requires_login` |
| A2 | As a **developer**, I want to open findings not assigned to me, so that I can exploit them or sell them. | ReBAC rule on the details page and on list and dashboard queries. | `Unassigned_developer_cannot_open_finding`, `Index_shows_developer_only_their_assigned_findings`, `Dashboard_counts_only_open_findings_the_user_can_see` |
| A3 | As a **developer**, I want to set my overdue finding to *Accepted Risk*, so that it stops showing as open. | ABAC rule, checked server-side even though the option is hidden in the form. | `Developer_cannot_set_accepted_risk` |
| A4 | As an **external reporter**, I want to add hidden form fields (status, assignee, source), so that my report skips triage or lands on a specific person. | Forms bind to input models with only the allowed fields. | `Report_ignores_fields_that_are_not_on_the_form`, `Edit_ignores_fields_that_are_not_on_the_form` |
| A5 | As an **attacker who stole a database backup**, I want to read all vulnerabilities, so that I can attack the products. | AES-256-GCM encryption of finding text. The key is not in the database. | `Finding_text_fields_are_encrypted_in_the_database` |
| A6 | As an **insider with database access**, I want to change a finding's description, so that the real problem is hidden. | GCM authentication tag: a changed ciphertext fails to decrypt. | `Tampered_value_fails_to_decrypt`, `Value_moved_to_another_column_fails_to_decrypt` |
| A7 | As an **auditor**, I want to edit findings, so that I can cover up a mistake. | Auditor has no write policy. | `Auditor_can_view_but_not_edit_or_assign` |
| A8 | As an **attacker**, I want to trick a logged-in analyst's browser into submitting a form (CSRF), so that findings get closed. | Antiforgery token on every POST. Logout is POST-only. | All form tests post with a token |
| A9 | As an **attacker**, I want to frame the app on my site (clickjacking), so that an analyst clicks "Save" without knowing. | CSP `frame-ancestors 'none'`. | ZAP DAST gate |
| A10 | As an **attacker**, I want to steal the OIDC authorization code with a malicious redirect URI, so that I can log in as the victim. | Keycloak allows only exact redirect URIs. PKCE is required. | Verified manually: Keycloak rejected a wrong host |
| A11 | As an **attacker**, I want to flood the public form, so that real reports drown or the database fills. | Rate limit: 5 submissions per IP address per 10 minutes. | `Report_form_is_rate_limited` |
| A12 | As an **attacker**, I want to slip a malicious package into a dependency, so that my code runs in the app. | SCA in CI, SBOM + Grype scan of the image before push. | CI gates |
| A13 | As an **analyst**, I want to close a finding and later deny that I did it, so that I avoid the blame. | Every change is saved in the audit trail with the user and the time. | `Edit_is_recorded_but_not_the_encrypted_text`, `Reassignment_is_recorded` |
| A14 | As a **developer**, I want to open linked findings or export a report, so that I see findings not assigned to me. | Linked findings and the export use the same ReBAC rule as the findings list. | `Developer_does_not_see_linked_findings_that_are_not_assigned_to_them`, `Developer_exports_only_their_assigned_findings` |

## 5. Changes and additions compared to the spec

### Changes to the spec's requirements

| Spec | What we did | Why |
|---|---|---|
| Developer: view findings and update their status and details | Developers only see and edit findings **assigned to them** | Least privilege. The tracker is a list of unpatched vulnerabilities (ReBAC, section 2). |
| Developer can update status | Developers can't set *Accepted Risk* | Accepting a risk is a business decision (ABAC, section 2). |
| Doesn't say who approves public disclosures | PM | The spec only rules out Analyst and Developer. |
| Severity: categorical, CVSS or EPSS | Categorical: Critical, High, Medium, Low | The simplest of the three options, and enough for triage and the dashboard. |
| FIND-07 doesn't say who links findings | Analyst and PM | Linking duplicates is part of triage. |
| FR-RPT-02: report as PDF or JSON | JSON, without descriptions and reporter emails | No extra library. The file leaves the app, so it only holds what a report needs (data minimisation). |
| AUTH-04 (SHOULD): PMs change roles | Not built | Roles live in Keycloak, the source of truth for users. They are changed in Keycloak's admin console. |
| FIND-03 (SHOULD): file attachments | Not built | Uploads are a big attack surface (file types, size, malware, storage, encryption). |

### Requirements we added

These are not in the spec. Most came from our threat model, the security audit and the pentest.

| Requirement | Why | Where |
|---|---|---|
| Every finding records its intake channel (Internal, External, Scan) | The spec's overview names three intake channels | `Data/Finding.cs` |
| The public report form allows 5 submissions per IP address per 10 minutes | Flooding the form (abuse case A11, threat T3) | `Program.cs` |
| An account is locked for a while after 5 wrong passwords | Password guessing | Keycloak realm file |
| A login session lasts 30 minutes and is not renewed | A user disabled in Keycloak is locked out (T21) | `Program.cs` |
| Only the app's own host name is accepted | A forged Host header showed an error page (T22) | `appsettings.json` |
| The app uses its own limited database account, not the superuser | A hacked app can't take over the database server (T23) | `db/init/01-app-user.sql` |
| Security headers on every response (CSP, nosniff, Permissions-Policy, COOP, COEP, CORP) | Found missing by ZAP and the pentest | `Program.cs` |
| The audit trail never stores the encrypted text or reporter emails | Keeps the protection from FIND-11 | `Data/AuditEntry.cs` |
| Security requirements (section 3) and abuse cases (section 4) | W38 | This document |
