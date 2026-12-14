# Tor: Active Directory sign-in for Orchard Core

**Status: stable (1.1.0).** A line-by-line security review of 0.1.0-preview was done, its checklist was run
again on 1.0.0, and I reviewed the whole code again for 1.1.0; the risks that remain are listed in
[`THREAT-MODEL.md`](THREAT-MODEL.md#residual-risks). Tor runs on one production site; an earlier version has
run on several sites. When a sign-in fails, [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) goes from the
log line to the cause. What 1.x keeps stable is listed in
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md). Report problems through GitHub's private
vulnerability reporting (Security tab), not as a public issue.

Tor is an [Orchard Core](https://orchardcore.net/) module that lets Active Directory domain accounts
sign in on Orchard's own login page. A companion feature, **Tor Account**, gives each signed-in user
an account page at `/account` that shows their own directory details and lets them change their
domain password, domain picture and contact details.

Tor is MIT licensed (see [`LICENSE`](LICENSE)).

## How it works

- **It binds as the signing-in user.** Tor takes the name and password typed on Orchard's login form
  and binds to the domain controllers with them (Negotiate over LDAPS, port 636). There is no service
  account, and Tor stores no directory password. Everything Tor reads about the user is read with the
  user's own bind.
- **Access is gated by group membership.** After the bind, Tor reads the user's `tokenGroups`
  (nested groups included) and compares them with the groups named in the `GroupRoles` setting. A
  user in none of those groups is refused.
- **Groups map only to the roles you configure, and only those roles are touched.** Each group in
  `GroupRoles` names one Orchard role. The map is **empty by default**: until you configure it, no
  directory account can sign in. At every sign-in Tor adds the mapped roles the user should have and
  removes mapped roles the user no longer qualifies for. It never adds or removes a role that is not
  in the mapping.
  - **Administrator is refused unless you allow it.** An entry that maps a group to `Administrator`
    (any letter case), or to the role Orchard reports as its admin role, is ignored with a warning in
    the log unless `AllowAdministratorMapping` is `true`. When it is `true`, a warning is logged at
    start-up. While the flag is off, the user's other mapped roles still apply.
  - **Roles that do not exist are not granted.** A mapped role that does not exist in Orchard is
    ignored with a warning; Tor does not create roles. A user whose mapped roles all cannot be
    granted is refused.
  - The effective mapping (group and role names only) is written to the `Tor.Audit` log at start-up.
- The number of local (break-glass) accounts in `LocalAccounts`, never their names, is written to
  the `Tor.Audit` log at start-up, with a warning when the list is empty.
- **Sign-in throttling.** Failed sign-ins are counted per user name and per client address in a
  fixed window. The defaults are **5 failures per user name** and **20 failures per client address**
  in **15 minutes**, and all three are configurable (`MaxFailuresPerUser`, `MaxFailuresPerClient`,
  `FailureWindowMinutes`). While a name or address is blocked, Tor does not contact the domain at
  all, so attempts through the site stop adding to the domain's own lockout count. A domain that
  cannot be reached is not counted against the user. A successful sign-in clears the user name's
  count and gives the client address its attempt back. `name`, `DOMAIN\name` and `name@domain`
  (with the configured domain) count as one user name. Each attempt is checked and counted in one
  step, so parallel attempts cannot pass the limit. Keys are hashed, and the table holds at most
  50,000 windows: when it is full, expired windows are dropped first, then the oldest.
- **A local break-glass administrator.** Orchard user names listed in `LocalAccounts` keep
  Orchard's normal password sign-in, so the site can be administered when the domain cannot be
  reached. They are throttled and logged like domain sign-ins.
- **Audit logging.**
  - Every sign-in attempt, successful or not, writes one line to the logger `Tor.Audit`: the
    outcome, the reason for a failure, the user name as typed (control characters, line and
    paragraph separators and invisible format characters such as bidirectional overrides removed,
    at most 128 characters), the client address and whether it was a local or a directory
    sign-in. Never a password.
  - Directory sign-ins raise the same Orchard login events as Orchard's own login (see
    [Orchard's login checks](#orchards-login-checks)). With Orchard's **Users Audit Trail** feature
    enabled, a successful sign-in is recorded in Orchard's **Audit Trail** as "Logged in", a failed
    one as "Login failed" (user name as typed, never a password) and a locked-out one as "Login
    account locked". Orchard ships "Login failed" switched off; tick it under **Settings > Audit
    Trail > User** to record failures. The client address is in the Audit Trail only when its
    "Allow client IP address" setting is on; it is always in `Tor.Audit`.
  - Every account action on `/account` is written to `Tor.Audit` and, when Orchard's **Audit Trail**
    feature is enabled, to the Audit Trail under the category **Account** (the action, the names of
    the attributes involved and the outcome; never a value or a password).

More detail on a sign-in:

1. Orchard's anti-forgery check runs first. Tor's action filter then runs on the POST of Orchard's
   `AccountController.LoginPOST` (`OrchardCore.Users`). Tor adds no login page of its own.
2. A name listed in `LocalAccounts`, typed as a plain name (no `\` or `@`), goes on to Orchard's
   normal password sign-in. Any other name is a domain sign-in.
3. Orchard's login-form event `LoggingInAsync` is raised for every subscriber (this is where, for
   example, Orchard's reCAPTCHA checks the form). If any subscriber reports an error or fails, the
   sign-in is refused **before any directory call**.
4. If Tor's settings have a problem (see [Configuration](#configuration)), the sign-in is refused.
   A password longer than 256 characters is refused, and counted as a failure. Then Tor's throttle
   is checked, and the attempt counted, in one step. The name may be `name`, `DOMAIN\name` (NetBIOS
   or DNS domain name of the configured domain) or a user principal name. Anything else fails.
5. Tor binds as the user and reads, with that bind: the bind's own identity (WhoAmI), the user's
   object (SID, `sAMAccountName`, UPN, display name, mail, account control flags, expiry) and its
   `tokenGroups`, and the SIDs of the mapped groups.
6. The account is refused if it is disabled, locked out or expired, if its password has expired,
   or if it is in none of the mapped groups.
7. The Orchard user is matched by the account's SID, stored as an external login (provider `Tor`).
   If none matches, Tor creates an Orchard user with user name = `sAMAccountName`, email = `mail`
   (else the UPN) and a random 48-character local password that is never shown. If an Orchard user
   without that link already has the same user name, Tor refuses: it never takes over a local
   account. Mapped roles are added and removed as described above.
8. Orchard's checks on the user run, as after a good password in Orchard's own login: the user
   must be enabled, not locked out in Orchard, and allowed to sign in by Orchard's sign-in rules
   (`SignInManager.CanSignInAsync`), and no `ValidatingLoginAsync` subscriber (for example email
   confirmation or user moderation) may object.
9. A user with two-factor authentication turned on in Orchard, or required by Orchard's two-factor
   settings, is refused (see [Limitations](#limitations)). No cookie is issued.
10. Tor signs the user in with a non-persistent cookie, raises `LoggedInAsync` once, raises Orchard's
    `UserLoggedInEvent` workflow event when Workflows is enabled, and redirects to the return URL if
    it is local by ASP.NET Core's own rule (`Url.IsLocalUrl`), otherwise to the site root.

Every failure, whatever its cause, gives the same answer: Orchard's "Invalid login attempt." and a
redirect to the login page. Orchard's `LoggingInFailedAsync` event is raised exactly once per
failure. The cause goes only to Tor's `Tor.Audit` log. An unexpected error during a directory
sign-in also fails closed with the same answer. LDAP filter values are escaped (RFC 4515).

## Orchard's login checks

How a directory sign-in compares with Orchard Core 3.0.1's own password login
(`AccountController.LoginPOST`):

| Orchard's login | Directory sign-in through Tor |
|---|---|
| `LoggingInAsync` for every subscriber; errors stop the login | The same, before any directory call. Stricter: a subscriber that throws also stops the sign-in (Orchard logs it and carries on). |
| Password check (`CheckPasswordSignInAsync`, counts towards Orchard's lockout) | Tor's throttle, then the bind as the user and the group gate. A failed bind does not count towards Orchard's lockout counter; the domain's own lockout and Tor's throttle apply instead. |
| `ValidatingLoginAsync` for every subscriber (disabled user, email confirmation, moderation) | The same subscribers are asked, after Tor's own checks that the user is enabled, not locked out in Orchard and allowed by `CanSignInAsync`. Any objection refuses the sign-in with the generic answer; Orchard's own redirect (for example to the email confirmation page) is not used. |
| Locked out: "The account is locked out", `IsLockedOutAsync` | Refused with the generic answer; `IsLockedOutAsync` and then `LoggingInFailedAsync` (with the user) are raised. |
| Disabled user: Orchard's own `ValidatingLoginAsync` subscriber answers with its redirect | Tor checks `IsEnabled` first and refuses with the generic answer and `LoggingInFailedAsync` (with the user); that subscriber is not asked. |
| Two-factor: redirect to Orchard's two-factor step | Refused with the generic answer (not supported for directory sign-in). |
| Success: cookie (optionally persistent, "Remember me"), `LoggedInAsync`, `UserLoggedInEvent` workflow event | Cookie (never persistent; "Remember me" is ignored), `LoggedInAsync` once, `UserLoggedInEvent` once. |
| Failure: its login page again with a message for the cause ("Invalid login attempt.", "The account is locked out", a subscriber's own error); `LoggingInFailedAsync` once | For every cause, "Invalid login attempt." and a redirect to `~/Login`; `LoggingInFailedAsync` once. After a failed bind it is raised with the typed name, because no Orchard user has been looked up yet (Orchard raises it with the user after a wrong password). |

The side-by-side tests (`tests/Tor.Tests/SideBySideSignInTests.cs`) run each of these outcomes through Tor and
through Orchard 3.0.1's own login action and check that the events and redirects are the same, or differ only
as described here.

### Why Tor replaces the login action

Orchard Core 3.0.1 has no hook that replaces its password check. `AccountController.LoginPOST` calls
`SignInManager.CheckPasswordSignInAsync` itself, and the login-form events (`ILoginFormEvent`) only run before
the check (`LoggingInAsync`) and after it (`ValidatingLoginAsync`, `LoggedInAsync`, `LoggingInFailedAsync`).
A module that checks the password against another directory therefore has to take over that action, as Tor
does with an action filter, and repeat the steps around the check.
([`AccountController.cs` at v3.0.1](https://github.com/OrchardCMS/OrchardCore/blob/v3.0.1/src/OrchardCore.Modules/OrchardCore.Users/Controllers/AccountController.cs),
[`ILoginFormEvent.cs` at v3.0.1](https://github.com/OrchardCMS/OrchardCore/blob/v3.0.1/src/OrchardCore/OrchardCore.Users.Abstractions/Events/ILoginFormEvent.cs);
confirmed in [Discussion #20342](https://github.com/OrchardCMS/OrchardCore/discussions/20342).)

The risk is that Orchard changes that sequence in a later version and Tor doesn't follow. I guard against it
in three ways: the side-by-side tests above; a weekly CI job that builds and tests Tor against the newest
Orchard Core 3.0.x and against Orchard's main branch; and a warning in `Tor.Audit` at start-up when
`OrchardCore.Users` is not a version Tor was tested with. A supported credential-check hook in Orchard Core
would remove the need for any of this; I have asked about one in
[Discussion #20342](https://github.com/OrchardCMS/OrchardCore/discussions/20342).

Local break-glass accounts (`LocalAccounts`) go through Orchard's own login and get all of
Orchard's checks. When Tor's throttle blocks one, Orchard's login does not run, and Tor raises
`LoggingInFailedAsync` itself. When Orchard refuses one (it would show its login page again, with
its own message, such as "The account is locked out"), Tor answers as for a directory failure
instead: "Invalid login attempt." and a redirect to the login page, so a break-glass name cannot
be told apart from other names. Orchard has already raised its failure event. A redirect to
Orchard's two-factor step is kept.

While Tor is enabled it also sets Orchard's sign-in cookie, for every sign-in, to
`HttpOnly`, `Secure` (HTTPS only), `SameSite=Lax`, with an 8-hour sliding expiry and an absolute
lifetime: a session ends `MaxSessionHours` (12 by default) after the sign-in that started it, however
often it is used, and the user signs in again. This applies to directory and local sign-ins alike.
While it is disabled, Tor does nothing and Orchard's sign-in behaves as it does without Tor.

## Requirements

What this was built and tested with:

- Orchard Core **3.0.1**
- .NET **10** (SDK 10.0)
- An Active Directory domain whose domain controllers accept LDAPS on port 636, with certificates
  that name each server as it is listed in `Servers`, and that the web server trusts.
- Orchard features: `OrchardCore.Users` and `OrchardCore.Roles` (Tor); additionally
  `OrchardCore.Users.CustomUserSettings` and `OrchardCore.Media` (Tor Account). `OrchardCore.AuditTrail`,
  Orchard's Users Audit Trail and Workflows are optional.
- Packages: the module references Orchard's `OrchardCore.Media` package, which brings
  SixLabors.ImageSharp (used for the account page's picture uploads); see `NOTICE.md`.

Other versions of Orchard Core or .NET have not been tested.

### Tested with

| Component | Version | How |
|---|---|---|
| Orchard Core | 3.0.1 | Unit tests; scratch sites; one production site |
| .NET | 10 (runtime 10.0.15, SDK 10.0) | Unit tests on Windows and Linux (CI); production on Windows |
| Web server | IIS on Windows Server 2025 | Production |
| Active Directory | Windows Server 2025 domain controller, domain and forest functional level 2025 | Production |
| Transport | LDAPS (port 636), TLS 1.3, certificate from an internal two-tier certificate authority (issuing and root) | Production |

LDAP on port 389 (`UseLdaps: false`) is covered by unit tests only. The real-domain tests in
`DomainIntegrationTests.cs` need two test accounts and were not part of this pass. Other directory layouts are
described in the release notes of each version, with what was and was not covered.

## Supported versions and compatibility

The latest 1.x release is supported; security fixes come as a new 1.x release (see
[`SECURITY.md`](SECURITY.md)). Within 1.x, setting keys, their defaults and ranges, the feature
ids, permission names and the `Tor.Audit` log texts only change in a new major version. A setting
or behaviour that is to be removed is marked deprecated in [`CHANGELOG.md`](CHANGELOG.md) at least
one minor release before. Every setting, feature, permission, claim and log event is listed in
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md). Settings from 0.1.0-preview.1 and 1.0.0 load unchanged in
1.1.

## Installation

Tor is packaged as `LaughingDragon.OrchardCore.ActiveDirectory`, a NuGet package with symbols and
SourceLink. Until that package is published on nuget.org, install from source.

**From the package (once published):**

1. Add the package to your Orchard Core web project:
   `dotnet add package LaughingDragon.OrchardCore.ActiveDirectory --prerelease`.
2. Add the configuration below to the server's settings (not to the repository).
3. Build and deploy the site, then enable the feature (see [Features](#features)).

**From source:**

1. Copy `src/Tor` into your Orchard Core web solution (or add this repository as a submodule) and
   add a project reference to `Tor.csproj` from your Orchard web project.
2. This repository uses central package management. If your solution does not, add the package
   versions from [`Directory.Packages.props`](Directory.Packages.props) to `Tor.csproj`; if it does,
   add those `PackageVersion` entries to yours.
3. Add the configuration below to the server's settings (not to the repository).
4. Build and deploy the site, then enable the feature (see [Features](#features)).

### Features

The module has two features, under **Configuration > Features** in the Security category:

- **Tor** (`Tor`): the directory sign-in on Orchard's login page. Enable it to turn on directory
  sign-in; it depends on `OrchardCore.Users` and `OrchardCore.Roles`.
- **Tor Account** (`Tor.Account`): the account page at `/account`. It depends on **Tor**, so enabling
  it also enables the sign-in; disabling **Tor** also disables it.

To build and test this repository on its own:

```
dotnet restore Tor.slnx
dotnet build Tor.slnx
dotnet test Tor.slnx
```

## Upgrading from earlier versions

- **There is no default role mapping any more.** Earlier versions mapped `Intranet-Users` to
  `Intranet Users`, `Intranet-Admins` to `Administrator` and `Intranet-Guests` to `Guests` by
  default. This release has no default mapping: before upgrading, add an explicit `GroupRoles` entry
  for every group that should be able to sign in, or no directory account can sign in.
- **Administrator needs the flag.** Set `AllowAdministratorMapping` to `true` only if a group should
  map to `Administrator`; without it, that entry is ignored.
- **Keep a local break-glass account** in `LocalAccounts` (and its password) available before
  upgrading, so you can still sign in if the mapping is wrong.
- **Two-factor directory accounts are refused.** A directory user with Orchard two-factor
  authentication turned on, or required for them, can no longer sign in through the directory.
- **Failed sign-ins in the Audit Trail.** Failed directory sign-ins reach Orchard's Audit Trail only
  if Orchard's Users Audit Trail feature is enabled and **Settings > Audit Trail > User > Login
  failed** is ticked (Orchard ships it unticked). They are always in the `Tor.Audit` log.

## Configuration

Tor reads the section `OrchardCore:Tor` of the site's configuration (for example
`appsettings.Production.json` on the server). All values below are examples.

```json
{
  "OrchardCore": {
    "Tor": {
      "Domain": "corp.example.com",
      "NetBiosName": "CORP",
      "Servers": [ "dc01.corp.example.com", "dc02.corp.example.com" ],
      "UseLdaps": true,
      "TimeoutSeconds": 10,
      "GroupRoles": {
        "Web-Members": "Members",
        "Web-Guests": "Guests",
        "Web-Admins": "Administrator"
      },
      "AllowAdministratorMapping": false,
      "LocalAccounts": [ "breakglass-admin" ],
      "MaxFailuresPerUser": 5,
      "MaxFailuresPerClient": 20,
      "FailureWindowMinutes": 15,
      "MaxSessionHours": 12,
      "OfficeChoices": [ "Head Office", "North Wing" ]
    }
  }
}
```

| Setting | Default | Meaning |
|---|---|---|
| `Domain` | (empty) | DNS name of the domain. Required. |
| `NetBiosName` | (empty) | NetBIOS name of the domain. Required. |
| `Servers` | (empty) | Domain controller host names, as named on their LDAPS certificates. Required. |
| `UseLdaps` | `true` | LDAPS on port 636. When `false`, sign-in uses LDAP on port 389 with Negotiate signing and sealing, and the password change on `/account` is refused. |
| `TimeoutSeconds` | `10` | LDAP timeout, 1 to 60 seconds. |
| `GroupRoles` | (empty) | Group (`sAMAccountName`) → Orchard role. The sign-in gate and the only roles Tor manages. With no entries, no directory account can sign in. Entries for roles that do not exist are ignored with a warning. |
| `AllowAdministratorMapping` | `false` | Whether an entry may map a group to `Administrator` (or to Orchard's admin role). While `false`, such entries are ignored with a warning. When `true`, a warning is logged at start-up. |
| `LocalAccounts` | (empty) | Orchard user names that keep Orchard's password sign-in (break-glass). |
| `MaxFailuresPerUser` | `5` | Failed sign-ins allowed per user name in the window; at least 1. |
| `MaxFailuresPerClient` | `20` | Failed sign-ins allowed per client address in the window; at least 1. |
| `FailureWindowMinutes` | `15` | Length of the throttling window, at least 1 minute. |
| `MaxSessionHours` | `12` | Absolute session lifetime in hours, 1 to 720: every sign-in ends this long after it was made, however often it is used. |
| `OfficeChoices` | (empty) | Tor Account: fixed choices for the Location field. |
| `OfficeContentType` | (empty) | Tor Account, optional: a content type whose published titles are added to the Location choices. |
| `OfficePathPrefix` | (empty) | Tor Account, optional: with `OfficeContentType`, only items whose address starts with this path. |

In this example the `Web-Admins` entry is ignored, because `AllowAdministratorMapping` is
`false`: members of `Web-Admins` who are in no other mapped group cannot sign in, and members
who are also in `Web-Members` sign in with `Members` only. Set the flag to `true` only if
a directory group really should make its members Orchard administrators.

Turning `AllowAdministratorMapping` off later does not take `Administrator` away from users who
already have it: while the flag is off, Tor no longer manages that role. Remove it by hand under
**Security > Users** if needed.

Tor checks these settings. If one is missing or out of range, Tor logs an error for each problem at
start-up and refuses every directory sign-in until it is fixed; the break-glass accounts still work,
and the throttle never switches off. When `UseLdaps` is `false`, a warning is logged at start-up. Tor
does not create roles; create the mapped roles in Orchard first.

Tor's audit lines use the logger name `Tor.Audit`; route that logger to a file or other target in
your logging configuration if you want them kept apart.

## The break-glass account

- Create a normal Orchard user (for example during Orchard setup) and list its user name in
  `LocalAccounts`.
- Typed as a plain name on the login page, it signs in with Orchard's own password check, not
  through the domain. Typed as `DOMAIN\name` or `name@domain`, it is treated as a domain sign-in.
- It has no directory link, so on `/account` it has no directory details and no domain actions; it
  can only set its picture on the site.
- It is throttled under its own key and every attempt is written to `Tor.Audit`.
- Give it a long, unique password, and keep the list short.

## The account page (Tor Account)

`/account` always describes the signed-in user. No route or form takes a user id; every action works
on the signed-in user, and every directory action binds as that user and checks that the bound
account's SID is the SID linked to the Orchard user. Forms post and redirect back to `/account`, so
no typed value is ever shown again.

**Directory details.** At each directory sign-in, Tor saves a snapshot of the user's own directory
object on the Orchard user (Custom User Settings type `DirectoryProfile`): display name, mail, UPN,
title, department, description, telephone number, mobile, office, when created, password last set
and expiry, last logon, account expiry, enabled, home directory, mapped groups, computers whose
`managedBy` is the user, and `thumbnailPhoto` (JPEG or PNG up to 100 KB). Values are length-capped.
The page shows the snapshot "as of your last sign-in"; it is not read live.

**Actions**, each asking for the current password and binding as the user:

| Action | Writes | Notes |
|---|---|---|
| Change domain password | `unicodePwd` | LDAPS only. The domain's password policy applies. The Orchard session stays signed in. |
| Change domain picture | `thumbnailPhoto` | JPEG or PNG up to 2 MB, at most 12,000 pixels a side and 16 million pixels; re-encoded to a 96×96 JPEG without metadata. |
| Change contact details | `telephoneNumber`, `mobile`, `physicalDeliveryOfficeName` | Only values that differ are written. Phones: digits, spaces and `+ - ( ) .`, at most 64 characters. Location: one of the configured choices; with no choices configured there is no Location field and it is never written. |
| Picture on this site | Orchard Media library | 256×256 JPEG in `site-profile/{user id}/` with a random file name; no domain bind. Available to local accounts too. Can be removed. |

Only the attributes in the table can be written; anything else is refused before the directory is
contacted.

**Limits.** The three domain actions share one budget per user of 3 attempts in 15 minutes, so that
together with sign-in failures they stay below a typical domain lockout threshold. The site picture
has its own budget of 10 uploads in 15 minutes. These limits are fixed in code.

**Permissions.** `ManageOwnAccount` implies all of the others: `ViewOwnAccount`,
`ChangeOwnDomainPassword`, `ChangeOwnDomainPicture`, `ChangeOwnContactDetails`,
`ChangeOwnSitePicture`. When the feature is first enabled, Orchard grants them by default to roles
of these names if they exist: `Administrator` (all), `Intranet Users` (`ManageOwnAccount`) and
`Guests` (`ViewOwnAccount`, `ChangeOwnDomainPassword`, `ChangeOwnSitePicture`). Adjust them under
**Security > Roles**.

**Other addresses.** `/account/picture` returns the user's own domain picture and `/account/avatar`
the site picture or, failing that, the domain picture. Every response from `/account`, these two
included, is sent with `Cache-Control: private, no-store`, and the pictures also with
`X-Content-Type-Options: nosniff`.

**Theming.** The page is built from the shapes `AccountPage`, `AccountProfile`, `AccountPassword`,
`AccountPicture`, `AccountContact` and `AccountSitePicture`. The module has plain Razor templates for
each; a theme can override them (for example with Liquid templates of the same names).

## Tests

`tests/Tor.Tests` holds unit tests for name parsing, group-to-role mapping (including the
`AllowAdministratorMapping` guard and how configuration binds), SIDs, LDAP escaping, bind error
classification, expiry, throttling, audit text, the account actions, picture processing and the
Location choices. `LoginFilterTests.cs` checks the directory sign-in against Orchard's login
sequence with stand-ins for the directory, the Orchard user and Orchard's login events: the order of
the events, no directory call after a login-form error, one failure event per failure, one success
event per success, no cookie on any failure, the same answer for every failure, and no password in
any log line or event. `HardeningTests.cs` holds one section per fix from the security review: the
login password limit, the return-address rule, the log text, the settings check, the throttle (one
count per person, hashed keys, the cap, parallel attempts), the break-glass answer, the absolute
session lifetime, the cache headers and the picture size. No unit test contacts a domain controller.

`DomainIntegrationTests.cs` runs against a real domain from a domain-joined Windows machine. It
reads two test accounts' credentials from Windows Credential Manager (targets `Tor-Test-Member` and
`Tor-Test-Outsider`, see the file header) and is skipped when they are not stored. It never prints
a password.

## Limitations

- **Two-factor accounts are refused, not supported.** A directory sign-in is the user name and
  password only. A directory user who has two-factor authentication turned on in Orchard, or for whom
  Orchard requires it (site-wide or by role), cannot sign in through the directory: the sign-in is
  refused with the generic answer, and the cause is logged. Do not turn on Orchard's two-factor
  requirement for roles that directory users hold. Orchard's two-factor sign-in still works for the
  local break-glass accounts. The reason is in Orchard Core itself: it has no supported way to hand a user on to
  its two-factor step after an external module has checked the password, and no hook to replace its own
  password check (confirmed by the Orchard community, Discussion #20342), so Tor refuses rather than skip
  the second factor. Orchard's own external logins (OpenID, Microsoft Entra ID and others) do skip it:
  they sign in with `ExternalLoginSignInAsync(..., bypassTwoFactor: true)`. I decided Tor won't. The cause is
  logged as `two-factor account: not supported for directory sign-in` (see
  [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md#two-factor)).
- **One domain only.** Accounts of the configured domain sign in; accounts of trusted domains or forests are
  refused, and groups from other domains don't count for `GroupRoles`.
- **Behind a reverse proxy**, configure ASP.NET Core's forwarded headers. Without them every user has the
  proxy's address, and the per-address throttle (20 failures in 15 minutes) then blocks everyone.
- **Linked users have a random local password** that nobody sees. Keep Orchard's Reset Password feature and
  OpenID password grants off for directory users, or they could get around Tor.
- **The answer never says why a sign-in failed**, including for two-factor accounts and Orchard
  objections such as an unconfirmed email. Users must ask an administrator, who finds the cause in
  the `Tor.Audit` log.
- **"Remember me" is ignored** for directory sign-ins: the cookie is never persistent.
- **No single sign-on.** Users type their domain password on the site's login page; there is no
  Kerberos or Windows integrated sign-in.
- **Security review.** A line-by-line security review of 0.1.0-preview was done and its fixes
  are in this release; its checklist was run again on 1.0.0, and the fixes from my review of 1.0.0 are in
  1.1.0. The remaining risks are listed in
  [`THREAT-MODEL.md`](THREAT-MODEL.md#residual-risks).
- **Verified on one production site only**, on Windows Server with IIS, Orchard Core 3.0.1 and
  .NET 10 (see "Tested with"). An earlier version of Tor has run on several sites.
- **LDAPS required.** LDAPS is the default and the configuration that was used in production; the
  password change works only over LDAPS. The signed-and-sealed LDAP fallback for sign-in exists but
  is not recommended.
- **Throttling is in memory, per process.** An application restart clears the counts, and several
  web servers each count separately. When the table is full, the oldest windows are dropped. The
  domain's own lockout policy still applies.
- **Sessions end after 12 hours** by default (`MaxSessionHours`), whatever the activity: users sign
  in again.
- **Role mapping is only as narrow as its configuration.** Only `Administrator` (and Orchard's admin
  role) is guarded by `AllowAdministratorMapping`. Any other role you map is granted as configured,
  including a custom role that carries administrator-level permissions.
- **Pictures:** EXIF orientation is not applied (metadata is skipped on purpose), so a sideways phone
  photo stays sideways. Uploads over 16 million pixels are refused. Picture processing uses
  SixLabors.ImageSharp, which comes with Orchard's Media package; Tor holds it at 3.2.1, which fixes
  the advisories published for 3.1.12. It is a transitive dependency, so no Six Labors licence key is
  needed to build Tor or a site that uses it; see `NOTICE.md`. Tor stays on ImageSharp 3 for now: with
  ImageSharp 4, Orchard Core 3.0.1's own Media resizing fails, and a newer ImageSharp.Web (3.3.0 or 4.x) makes
  a site's Release build require a Six Labors licence key. Tor will move to ImageSharp 4 once Orchard Core is
  built on it (the release/3.0 line, OrchardCMS/OrchardCore#20238, or later).
- **The snapshot is as of the last sign-in or account action**, not live.

## Licence

MIT. Copyright (c) 2026 Liam P. Ward. See [`LICENSE`](LICENSE). Third-party packages are listed with
their licences in [`NOTICE.md`](NOTICE.md). Vulnerability reporting: [`SECURITY.md`](SECURITY.md).
