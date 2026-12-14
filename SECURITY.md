# Security policy

Tor handles domain passwords, so security reports are welcome and are treated as the most important kind
of issue. This policy says how to report one, what happens next and which versions get fixes. My
side of the process is in [`docs/security/PROCEDURE.md`](docs/security/PROCEDURE.md).

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **private vulnerability reporting**, which is
enabled for this repository: open the repository's **Security** tab and choose **Report a vulnerability**.
The report is visible only to you and me, and it becomes the draft of the advisory, so the
discussion, the fix and the credit stay in one place.

Please do not open a public issue, discussion or pull request for a vulnerability, and do not mention it
in one. If you are not sure whether something is a vulnerability, report it privately anyway.

If you cannot use GitHub, open a public issue that says only that you have a security report and need
another way to send it, with no details; I will reply with a private channel.

## What to include

Include what you can of:

- the affected feature (**Tor** sign-in or **Tor Account**) and the version, or the commit;
- what an attacker can do, and what they need first (anonymous, signed-in user, stolen cookie, network
  position, server access);
- the steps to reproduce, or a proof of concept;
- the configuration involved, with your own values replaced by examples (`corp.example.com`, `CORP`,
  `dc01.corp.example.com`); never send real passwords, host names, user names or log files from a
  production site;
- the Orchard Core and .NET versions, and anything else on the site that matters (other login features,
  reverse proxy, two-factor settings);
- whether you want to be credited, and under which name.

A report does not need to be complete: send what you have.

## What to expect

These are my targets as the only maintainer, not guarantees. There is no bug bounty.

| Step | Target |
|---|---|
| Acknowledgement of the report | Within 5 working days |
| First assessment (confirmed or not, severity, affected versions) | Within 10 working days |
| Progress updates while the report is open | At least every 14 days |

A confirmed vulnerability gets a fix, or a documented mitigation when a fix takes longer, within these
targets from the confirmation:

| Severity | Examples for Tor | Fix or mitigation |
|---|---|---|
| Critical | Sign-in without a valid domain password; any directory user gaining Orchard administrator without `AllowAdministratorMapping`; a password written to a log or a response | 7 days |
| High | Acting on another user's account; bypassing the group gate or the throttle; certificate validation turned off | 30 days |
| Medium | Telling failure causes apart (valid name, disabled, break-glass); open redirect; log forgery | 90 days |
| Low | Hardening gaps with no direct exploit | The next planned release |

Severity is agreed with the reporter. A CVSS score may be given in the advisory, but the table above
decides the target.

When the fix is released, a GitHub Security Advisory is published (with a CVE when the issue qualifies),
the release notes in `CHANGELOG.md` name the advisory, and the reporter is credited unless they ask not to
be. Please keep the details private until the advisory is published, or for at most 90 days from the
report, whichever comes first; if more time is needed, I will ask and explain why.

## Supported versions

Security fixes are released as a new release of the latest 1.x minor version (a patch release, or a new minor
release when the fix needs a new setting). They are not back-ported to earlier minor versions or previews.

| Version | Supported |
|---|---|
| 1.1.x (latest release) | Yes |
| 1.0.x | No: upgrade to 1.1 (1.0 settings load unchanged) |
| 0.1.0-preview.* | No: upgrade to 1.1 (preview settings load unchanged) |

Tor is built and tested only with Orchard Core 3.0.1 on .NET 10. Reports against other Orchard Core or
.NET versions are welcome, but a fix is only tested on that combination.

## Compatibility

Within 1.x, setting keys, their defaults and their ranges only change in a new major version, and so do
the feature ids, permission names and the `Tor.Audit` log texts. A setting or behaviour that is to be
removed is marked deprecated in `CHANGELOG.md` at least one minor release before. The full list is in
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md). A security fix may break this promise only when there is
no other way to close the vulnerability; the advisory then says so.

## Scope

In scope: the code in this repository (the `Tor` and `Tor.Account` features, their tests and the build
scripts) and the package `LaughingDragon.OrchardCore.ActiveDirectory` built from it.

Out of scope: Orchard Core itself, .NET, Windows, Active Directory and the third-party packages listed in
`NOTICE.md`. Please report those to their own maintainers; for Orchard Core, follow its security policy at
https://github.com/OrchardCMS/OrchardCore/blob/main/SECURITY.md. If a problem sits between Tor and one of
those (for example Tor relying on an Orchard Core behaviour that turns out to be unsafe), report it here
and I will coordinate. Known advisories for packages this project depends on are already
shown by `dotnet restore` with NuGet audit enabled; the ones that remain are listed in
[`THREAT-MODEL.md`](THREAT-MODEL.md#residual-risks).

Also out of scope: the residual risks already listed in `THREAT-MODEL.md`, unless you find a way to make
one worse than described there.

## Safe harbour

If you act in good faith under this policy, I will consider your research authorised, will
not pursue or support legal action against you for it, and will work with you to understand and fix the
problem. Good faith means that you:

- test only against your own installation or a test site you are allowed to test, never someone else's
  site or directory;
- do not access, change or keep other people's data beyond the minimum needed to show the problem, and
  delete anything you obtained once the report is closed;
- do not lock out, degrade or disrupt accounts or services you do not own;
- give me reasonable time to fix the problem before you disclose it.

This covers only what I, as the maintainer of this repository, can promise. It cannot authorise testing of
anyone else's site, directory or service.
