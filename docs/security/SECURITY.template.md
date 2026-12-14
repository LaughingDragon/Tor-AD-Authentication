<!--
Template: SECURITY.md for a community Orchard Core module.
Copy this file to the root of your repository as SECURITY.md, replace every {{PLACEHOLDER}}, delete the
sections marked OPTIONAL that do not apply, and remove this comment. Tor's own SECURITY.md (repository root)
is a filled-in example. Licence of this template: MIT, Copyright (c) 2026 Liam P. Ward.

Placeholders:
  {{MODULE_NAME}}           display name of the module, e.g. "Contoso Widgets"
  {{PACKAGE_ID}}            NuGet package id
  {{FEATURE_IDS}}           the Orchard feature ids the module declares
  {{REPORTING_CHANNEL}}     see "Reporting a vulnerability": keep ONE of the two variants
  {{SECURITY_CONTACT}}      only if private vulnerability reporting is NOT enabled: a dedicated address
                            or form that is not a personal inbox (e.g. security@<your-domain>)
  {{ACK_DAYS}}              working days to acknowledge (suggested: 5)
  {{ASSESS_DAYS}}           working days to a first assessment (suggested: 10)
  {{UPDATE_DAYS}}           days between progress updates (suggested: 14)
  {{CRITICAL_DAYS}} {{HIGH_DAYS}} {{MEDIUM_DAYS}}   fix-or-mitigation targets (suggested: 7, 30, 90)
  {{DISCLOSURE_DAYS}}       longest embargo before public disclosure (suggested: 90)
  {{SUPPORTED_VERSION}}     e.g. "2.1.x"
  {{UNSUPPORTED_VERSIONS}}  e.g. "2.0.x and earlier"
  {{ORCHARD_VERSION}} {{DOTNET_VERSION}}   what the module is built and tested with
  {{SEVERITY_EXAMPLES_*}}   one line each: what Critical/High/Medium/Low mean for THIS module
-->

# Security policy

This policy says how to report a vulnerability in {{MODULE_NAME}}, what happens next and which versions get
fixes. The maintainers' side of the process is in `docs/security/PROCEDURE.md`.

## Reporting a vulnerability

<!-- Variant A (preferred): GitHub private vulnerability reporting is enabled for the repository. -->
Please report vulnerabilities privately through GitHub's **private vulnerability reporting**: open the
repository's **Security** tab and choose **Report a vulnerability**. The report is visible only to you and
the maintainers, and it becomes the draft of the advisory.

<!-- Variant B: private vulnerability reporting is NOT enabled. Never publish a personal address. -->
Please report vulnerabilities privately to {{SECURITY_CONTACT}}. Do not send them to a maintainer's
personal address.

Please do not open a public issue, discussion or pull request for a vulnerability, and do not mention it in
one. If you are not sure whether something is a vulnerability, report it privately anyway.

## What to include

Include what you can of:

- the affected feature ({{FEATURE_IDS}}) and the version, or the commit;
- what an attacker can do, and what they need first (anonymous, signed-in user, administrator, network
  position, server access);
- the steps to reproduce, or a proof of concept;
- the configuration involved, with your own values replaced by examples (`example.com`); never send real
  passwords, keys, host names, user names or production logs;
- the Orchard Core and .NET versions, and other modules or settings that matter;
- whether you want to be credited, and under which name.

A report does not need to be complete: send what you have.

## What to expect

These are targets, not guarantees. <!-- Say whether there is a bug bounty; most community modules have none. -->

| Step | Target |
|---|---|
| Acknowledgement of the report | Within {{ACK_DAYS}} working days |
| First assessment (confirmed or not, severity, affected versions) | Within {{ASSESS_DAYS}} working days |
| Progress updates while the report is open | At least every {{UPDATE_DAYS}} days |

A confirmed vulnerability gets a fix, or a documented mitigation when a fix takes longer, within these
targets from the confirmation:

| Severity | What it means for {{MODULE_NAME}} | Fix or mitigation |
|---|---|---|
| Critical | {{SEVERITY_EXAMPLES_CRITICAL}} | {{CRITICAL_DAYS}} days |
| High | {{SEVERITY_EXAMPLES_HIGH}} | {{HIGH_DAYS}} days |
| Medium | {{SEVERITY_EXAMPLES_MEDIUM}} | {{MEDIUM_DAYS}} days |
| Low | {{SEVERITY_EXAMPLES_LOW}} | The next planned release |

Severity is agreed with the reporter. A CVSS score may be given in the advisory, but the table above
decides the target.

When the fix is released, a GitHub Security Advisory is published (with a CVE when the issue qualifies),
the release notes name the advisory, and the reporter is credited unless they ask not to be. Please keep
the details private until the advisory is published, or for at most {{DISCLOSURE_DAYS}} days from the
report, whichever comes first; if more time is needed, the maintainers will ask and explain why.

## Supported versions

| Version | Supported |
|---|---|
| {{SUPPORTED_VERSION}} | Yes |
| {{UNSUPPORTED_VERSIONS}} | No: upgrade to {{SUPPORTED_VERSION}} |

The module is built and tested with Orchard Core {{ORCHARD_VERSION}} on .NET {{DOTNET_VERSION}}.

## Scope

In scope: the code in this repository and the package {{PACKAGE_ID}} built from it.

Out of scope: Orchard Core itself, .NET and third-party packages. Please report those to their own
maintainers; for Orchard Core, follow its security policy at
https://github.com/OrchardCMS/OrchardCore/blob/main/SECURITY.md. If a problem sits between this module and
one of those, report it here and the maintainers will coordinate.

<!-- OPTIONAL: list known, accepted risks (for example a THREAT-MODEL.md "Residual risks" section). -->

## Safe harbour

If you act in good faith under this policy, the maintainers will consider your research authorised, will
not pursue or support legal action against you for it, and will work with you to understand and fix the
problem. Good faith means that you:

- test only against your own installation or a test site you are allowed to test, never someone else's
  site;
- do not access, change or keep other people's data beyond the minimum needed to show the problem, and
  delete anything you obtained once the report is closed;
- do not degrade or disrupt accounts or services you do not own;
- give the maintainers reasonable time to fix the problem before you disclose it.

This covers only what the maintainers of this repository can promise. It cannot authorise testing of
anyone else's site or service.
