# Security procedure for maintainers

One page, from report to published advisory. It is written for Tor and works for any community Orchard
Core module on GitHub; module-specific steps are marked **(Tor)**. The promises to reporters (times,
severity, safe harbour) are in [`SECURITY.md`](../../SECURITY.md); this page must not promise more.

Rules for the whole process: nothing about the vulnerability goes into a public issue, pull request,
commit message, branch name, CI log or public channel until the advisory is published. Never ask a reporter for, or
keep, real passwords, host names, user names or production logs.

## 1. Receive and acknowledge (within the acknowledgement target)

1. A private vulnerability report arrives as a **draft security advisory** (Security tab > Advisories).
   A report that arrives another way is copied into a new draft advisory by the maintainer, and the
   reporter is added to it as a collaborator if they have a GitHub account.
2. Reply in the advisory: thanks, the targets from `SECURITY.md`, and who will handle it.
3. If the report contains secrets or real site data, ask the reporter to rotate them, and remove them
   from the advisory text.

## 2. Triage (within the assessment target)

1. Reproduce on a test site or in a unit test, never on someone else's site. **(Tor)** Most of Tor can
   be reproduced with the stand-ins in `tests/Tor.Tests/Fakes.cs`; no unit test may contact a domain
   controller.
2. Decide: confirmed, not a vulnerability (explain why, offer a public issue for a hardening idea), or
   out of scope (point to the right project; for Orchard Core, its own `SECURITY.md`).
3. Agree the severity with the reporter using the table in `SECURITY.md`; add a CVSS vector if useful.
4. List the affected versions (check the oldest supported release, not just `main`) and fill in the
   advisory fields from [`ADVISORY.template.md`](ADVISORY.template.md).
5. **(Tor)** Check [`THREAT-MODEL.md`](../../THREAT-MODEL.md): is this a listed residual risk (then it is
   usually out of scope), or does it break a stated mitigation?

## 3. Private fix

1. In the draft advisory, **create a temporary private fork**. Work only there: branch, commits and pull
   request stay private and CI does not run on them, so build and test locally.
2. Write the test that fails first, then the fix. **(Tor)** Add a section to
   `tests/Tor.Tests/HardeningTests.cs`, one per fix, as for the earlier review.
3. Ask for a second review in the private fork: the reporter, another maintainer, or a trusted reviewer
   added as an advisory collaborator. A single-maintainer project should still get one other pair of eyes
   on a Critical or High fix.
4. Commit messages stay neutral until publication ("Harden sign-in name handling"), with no exploit.
5. If a fix needs longer than the target, write the workaround for the advisory first and agree a new
   date with the reporter.

## 4. Coordinated release

1. Agree a release date with the reporter. For a Critical or High issue in a module used by others, tell
   the Orchard Core maintainers privately a few days before if the fix depends on, or affects, Orchard
   Core behaviour.
2. Bump the patch version **(Tor: `Directory.Build.props`, the manifest follows it)**, add the
   `CHANGELOG.md` entry with the advisory id (no exploit details beyond the advisory text).
3. Merge the private fork's pull request from the advisory; this lands the fix on `main`.
4. Build and publish the release: **(Tor)** `build/pack.ps1` (SDK 10.0.401, drive `T:`), compare its
   `CONTENTSUMS` with the CI "Package (reproducible)" job, tag, publish the GitHub release with the
   assets, then push the package to nuget.org.
5. When the package is listed, deprecate the affected versions on nuget.org (reason: critical bugs /
   other, with the advisory link) for High and Critical issues.

## 5. Publish the advisory

1. Complete the advisory (affected and fixed versions, credit, timeline) and **request a CVE** from the
   advisory page when the issue qualifies; GitHub is the CVE Numbering Authority for it.
2. **Publish** the advisory as soon as the fixed package is downloadable. Publication makes the GHSA
   visible to Dependabot and NuGet audit, so sites using the package are warned on their next restore.
3. Update `SECURITY.md` and `THREAT-MODEL.md` if the supported versions, a mitigation or a residual risk
   changed.

## 6. Post-incident note (within 14 days of publication)

Add a short note to the advisory or the release (not a blame document):

- how the problem got in, and why review and tests did not catch it;
- what changed so the same class of problem is caught next time (a test, a pull request checklist item in
  `.github/pull_request_template.md`, a CodeQL query, a review item);
- whether the targets in `SECURITY.md` were met, and if not, why;
- whether other modules or Orchard Core itself could have the same problem; if so, report it to them
  privately.

Close the advisory's temporary private fork once the fix is on `main`.
