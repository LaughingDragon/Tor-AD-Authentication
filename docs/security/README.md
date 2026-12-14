# Security process for community Orchard Core modules

A small, concrete security process that any community Orchard Core module on GitHub can adopt, shown
working on Tor. Each file is short and can be copied as it is.

| File | What it is | Reuse |
|---|---|---|
| [`SECURITY.template.md`](SECURITY.template.md) | Security policy with placeholders: private reporting, what to include, response and fix targets by severity, supported versions, safe harbour | Copy to the repository root as `SECURITY.md` and fill in |
| [`../../SECURITY.md`](../../SECURITY.md) | Tor's policy, the template filled in | Example |
| [`ADVISORY.template.md`](ADVISORY.template.md) | Advisory text: id, severity, affected and fixed versions, description, impact, workarounds, credit, timeline | Paste into a GitHub draft security advisory |
| [`ADVISORY.EXAMPLE.md`](ADVISORY.EXAMPLE.md) | **EXAMPLE — not a real vulnerability.** The template filled in with invented content | Example |
| [`PROCEDURE.md`](PROCEDURE.md) | One-page maintainer procedure: triage, private fix in the advisory's temporary private fork, coordinated release, advisory and CVE, post-incident note | Copy; drop the steps marked (Tor) |
| [`REVIEW-2026-12.md`](REVIEW-2026-12.md) | Tor reviewed against its new policy: what it does for sign-in safety, what a reviewer should verify, what was not checked | Pattern for a module's own review |

The process relies only on GitHub features available to any public repository: private vulnerability
reporting, draft security advisories with temporary private forks, CVE requests through GitHub, and
Dependabot and NuGet audit picking up published advisories.
