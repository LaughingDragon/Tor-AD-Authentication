<!--
Template: security advisory for a community Orchard Core module.
Fill this in inside the GitHub draft security advisory (Security tab > Advisories), which holds the private
discussion and the temporary private fork. Publish it from there when the fixed release is out. Keep a copy
in the release notes. Replace every {{PLACEHOLDER}} and remove this comment.
Licence of this template: MIT, Copyright (c) 2026 Liam P. Ward.
-->

# {{ADVISORY_ID}}: {{TITLE}}

| Field | Value |
|---|---|
| ID | {{ADVISORY_ID}} (project id, e.g. `TOR-2027-001`); GHSA: {{GHSA_ID}}; CVE: {{CVE_ID or "not requested"}} |
| Package | {{PACKAGE_ID}} |
| Feature | {{FEATURE_IDS}} |
| Severity | {{Critical / High / Medium / Low}} (per `SECURITY.md`) |
| CVSS (optional) | {{CVSS_VECTOR}} ({{CVSS_SCORE}}) |
| Weakness (optional) | {{CWE_ID and name}} |
| Affected versions | {{e.g. ">= 1.0.0, < 1.0.3"}} |
| Fixed versions | {{e.g. "1.0.3"}} |
| Published | {{YYYY-MM-DD}} |

## Description

{{What is wrong, in plain words: which input, which code path, what check is missing or incorrect. Enough
for an administrator to judge exposure; no working exploit.}}

## Impact

{{Who can exploit it (anonymous, signed-in user, administrator, network position), what they need first,
and what they gain. Say which configurations are NOT affected.}}

## Mitigation and workarounds

- **Fix:** upgrade to {{FIXED_VERSION}}.
- **Workaround until you can upgrade:** {{a setting, a feature to disable, a proxy rule, or "none"}}.
- **How to check whether you were affected:** {{log lines, audit entries or other signs to look for}}.

## Credit

{{Reporter name or handle, as they asked to be credited, or "Reported privately; the reporter asked not to
be named."}}

## Timeline

All dates UTC.

| Date | Event |
|---|---|
| {{YYYY-MM-DD}} | Report received through {{channel}} |
| {{YYYY-MM-DD}} | Acknowledged |
| {{YYYY-MM-DD}} | Confirmed; severity agreed |
| {{YYYY-MM-DD}} | Fix ready in the temporary private fork |
| {{YYYY-MM-DD}} | Fixed release {{FIXED_VERSION}} published |
| {{YYYY-MM-DD}} | Advisory published{{; CVE assigned}} |

## References

- {{Link to the fixed release and its release notes}}
- {{Link to the fixing commit (after publication)}}
