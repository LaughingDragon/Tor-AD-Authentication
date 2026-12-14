**EXAMPLE — not a real vulnerability.** Everything below is invented to show how
[`ADVISORY.template.md`](ADVISORY.template.md) is filled in. No version of Tor has this problem: Tor removes
control, separator and format characters from logged names (`SignInAudit.Clean` in
`src/Tor/Services/SignInAudit.cs`, tested by `HelperTests.Audit_names_cannot_forge_log_lines` and
`HardeningTests.Separators_and_format_characters_are_removed_from_logged_names`). The versions, dates, ids
and reporter are fictional.

# EXAMPLE — not a real vulnerability: TOR-EXAMPLE-001: forged audit lines through the sign-in user name

| Field | Value |
|---|---|
| ID | TOR-EXAMPLE-001; GHSA: none (example); CVE: none (example) |
| Package | LaughingDragon.OrchardCore.ActiveDirectory |
| Feature | `Tor` |
| Severity | Medium (per `SECURITY.md`: log forgery) |
| CVSS (optional) | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (5.3), example only |
| Weakness (optional) | CWE-117: Improper Output Neutralization for Logs |
| Affected versions | `0.0.1-example` (fictional; no real release) |
| Fixed versions | `0.0.2-example` (fictional; no real release) |
| Published | 2026-01-01 (fictional) |

## Description

(Example.) The user name typed on the login form was written to the `Tor.Audit` log without removing line
breaks. A name containing a carriage return and line feed followed by text shaped like a log line produced
two lines in the log, the second written entirely by the attacker.

## Impact

(Example.) An anonymous attacker who can reach the login page could add forged lines to `Tor.Audit`, for
example a fake "Sign-in succeeded" line for another user, which could mislead an administrator reading the
log. No password, session or directory data was exposed, and the sign-in itself was not affected. Sites
that send `Tor.Audit` to a structured log target (one record per event, fields kept apart) were not
affected.

## Mitigation and workarounds

- **Fix:** upgrade to `0.0.2-example` (fictional).
- **Workaround until you can upgrade:** route the `Tor.Audit` logger to a structured target, so the user
  name stays a field of one record.
- **How to check whether you were affected:** look in `Tor.Audit` for lines that do not start with the
  logger's usual prefix, or for "Sign-in succeeded" lines with no matching Orchard Audit Trail "Logged in"
  entry.

## Credit

(Example.) Reported by "Example Reporter".

## Timeline

All dates UTC; all fictional.

| Date | Event |
|---|---|
| 2025-12-01 | Report received through private vulnerability reporting |
| 2025-12-02 | Acknowledged |
| 2025-12-04 | Confirmed; severity agreed as Medium |
| 2025-12-15 | Fix ready in the temporary private fork |
| 2026-01-01 | Fixed release `0.0.2-example` published |
| 2026-01-01 | Advisory published |

## References

- (Example.) Release notes of `0.0.2-example` in `CHANGELOG.md`.
- (Example.) The fixing commit, linked after publication.
