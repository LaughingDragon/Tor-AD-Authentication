# Troubleshooting

Every failed sign-in looks the same to the user: **"Invalid login attempt."** and the login page again. I made
it that way on purpose, so the page never tells anyone whether a name exists, is locked or lacks a group. The
cause is written to the `Tor.Audit` log, and this guide goes from what the log says to what to do.

`Tor.Audit` is an ordinary ASP.NET Core log category. With Orchard's default NLog set-up it ends up in
`App_Data/logs`. Search for `Tor.Audit`, or for the user name the person typed.

The tables below are checked by a test (`TroubleshootingGuideTests`): every refusal reason, account-action
outcome and start-up message in the code must appear here, so a new one can't be added without a line in this
guide.

## Sign-in refusals

A refused sign-in is logged as:

```text
Sign-in failed: user=<typed name> client=<address> via=<directory|local> reason=<reason>
```

"Counted" means the attempt counts towards Tor's throttle (`MaxFailuresPerUser`, 5 per name, and
`MaxFailuresPerClient`, 20 per address, in `FailureWindowMinutes`, 15).

| `reason=` | Likely cause | What to do | Counted |
|---|---|---|---|
| `bad credentials` | Wrong password, or a name the domain doesn't know. | Ask the user to check the password and the name (`CORP\name`, `name@corp.example.com` or `name`). If they are sure, check whether the domain has locked the account. | yes |
| `account disabled` | The account is disabled in Active Directory. | Enable it in AD if it should sign in. | yes |
| `account locked` | The domain has locked the account (its own lockout policy). | Unlock it in AD, or wait for the domain's lockout to end. Look for repeated failures from one address first. | yes |
| `account expired` | The account's expiry date (`accountExpires`) has passed. | Extend it in AD. | yes |
| `password expired` | The password has expired or must be changed at next logon. | The user changes it on a domain computer (Tor can't change an expired password, because it binds as the user). | yes |
| `account not readable` | The bind worked but the user's own entry could not be read. Usual causes: the account belongs to **another (trusted) domain**, which Tor refuses on purpose; or the account can't read its own entry. | Only accounts of the configured `Domain`/`NetBiosName` can sign in. For an account of this domain, check that it can read its own object (the default in AD). | yes |
| `directory unavailable` | No domain controller answered in time (`Servers`, `TimeoutSeconds`). The usual causes are an LDAPS certificate problem (the certificate is not trusted, or its name doesn't match the server name in `Servers`), a firewall on port 636 (389 with `UseLdaps: false`), DNS, **or the server's clock**: Kerberos fails when the clocks differ by more than 5 minutes. | Check from the web server: name resolution of each server in `Servers`, TCP 636, the domain controller certificate's subject or SAN against the name you configured, the certificate chain against the server's trusted roots, and the time (`w32tm /stripchart /computer:<dc>`). | no |
| `not a valid domain username` | The typed name is not a domain name shape (empty, too long, wrong domain prefix, characters AD doesn't allow). | The user types `name`, `CORP\name` or `name@<suffix>`. | yes |
| `password longer than 256 characters` | Longer than any domain password; refused before the bind. | Nothing: usually a paste error or a probe. | yes |
| `not in a managed group` | The account is in none of the groups in `GroupRoles`. Nested membership counts. Groups from other domains don't. | Add the user to a mapped group in AD, or add the group to `GroupRoles`. If `GroupRoles` is empty, nobody can sign in (see the start-up warning below). A linked user refused this way also loses the roles the mapping manages. | yes |
| `no mapped role can be granted` | The user's groups map only to roles that don't exist in Orchard, or to `Administrator` while `AllowAdministratorMapping` is off. | Create the role in Orchard, fix the role name in `GroupRoles`, or decide about `AllowAdministratorMapping`. The start-up log names each ignored role. | yes |
| `Orchard user disabled` | The linked Orchard user is disabled in Orchard (Users admin). | Enable the user in Orchard if they should sign in. | yes |
| `Orchard user locked out` | Orchard's own lockout is active for the linked user. Orchard also raises its "locked out" event. | Unlock the user in Orchard's Users admin, or wait for Orchard's lockout to end. | yes |
| `Orchard does not allow this user to sign in (confirmation required)` | Orchard's `CanSignIn` says no: usually email confirmation is required and the email is not confirmed. | Confirm the email in Orchard, or review Orchard's registration settings. | yes |
| `Orchard login check refused (<handler>)` | Another module's login-form check (`ValidatingLoginAsync`) objected, for example moderation. | Look at the named handler's own settings. | yes |
| `login form check refused` | A login-form check before the password (`LoggingInAsync`) reported an error, for example reCAPTCHA. | Check that module (for reCAPTCHA, its keys and the page's script). | yes |
| `login form check failed (<handler>)` | A login-form check before the password threw an error. Tor refuses here, whereas Orchard would log it and carry on. | The site log has the handler's exception; fix or disable that module. | yes |
| `two-factor account: not supported for directory sign-in` | The linked Orchard user has two-factor turned on, or Orchard requires it (site-wide or for one of the user's roles). | Turn two-factor off for that user, or don't require it for roles that directory users hold. See [Two-factor](#two-factor) below. | yes |
| `username belongs to an unlinked Orchard user` | An Orchard user with the same name already exists and isn't linked to this AD account, for example a local user, or a user linked to a different AD account that once had this name. | Rename or remove the other Orchard user. Tor never takes over an existing user. | yes |
| `Orchard user could not be created` | Orchard refused to create the user (the site log has Orchard's message: user name rules, a required field). If the email address was already in use, Tor retries with `<name>@invalid` before it gives up. | Check Orchard's user settings and the site log. | yes |
| `SID could not be stored` | The new Orchard user couldn't be linked to the AD account; Tor removes the half-made user again. | Check the site log for a database error; the next sign-in tries again. | yes |
| `Tor is not configured correctly` | A setting is invalid. Every directory sign-in is refused until it is fixed; the start-up log names the setting. | Fix the setting (see [`CONFIGURATION.md`](CONFIGURATION.md)) and restart the site. | no |
| `rate limited` | The name or the address reached Tor's throttle. **Behind a reverse proxy that doesn't forward the client address**, every user shares the proxy's address, so 20 failures from anyone block everyone. | Wait for the window to end (a restart also clears it). Configure ASP.NET Core's forwarded headers for your proxy. Look at the earlier failures for the same name or address. | no (it is the count) |
| `refused` | A request to the login action that was not a form (for example JSON or a query string). Also the fallback reason when nothing more specific applies. | Nothing for a browser. Look at what sent it. | no |
| `error <ExceptionType>` | Something unexpected failed; Tor fails closed. The site log has `Tor: directory sign-in failed with an error`. | Look at the exception type and the site log around that time. | yes |
| `local login refused` (`via=local`) | A break-glass account (in `LocalAccounts`) was refused by Orchard's own login: wrong password, Orchard lockout, a check that objected. **Also logged when the account uses Orchard's two-factor step**, because Orchard answers that with a redirect to another page. | Check the password and the user in Orchard. A two-factor break-glass sign-in that then succeeds is fine, but it counts towards the throttle. | yes |

A sign-in that worked is logged as `Sign-in succeeded: user=<name> client=<address> via=<local|directory LDAPS 636, Negotiate|directory LDAP 389, Negotiate signed and sealed>`.

### Two-factor

I chose to refuse directory users who have Orchard's two-factor authentication on, or for whom it is required.
Skipping it would be the alternative. Orchard Core 3.0.1 has no supported way to hand a user on to its
two-factor step after a module has checked the password. Orchard's own external logins (OpenID, Microsoft
Entra ID and others) bypass two-factor (`ExternalLoginSignInAsync(..., bypassTwoFactor: true)`); I decided Tor
won't. The user sees the generic answer; the log says `two-factor account: not supported for directory
sign-in`. Break-glass accounts keep Orchard's own two-factor step.

## Account page actions (Tor Account)

```text
Account action: user=<name> client=<address> action=<action> attributes=<names> outcome=<outcome>
```

`action` is `password`, `picture`, `contact`, `site-picture` or `site-picture-remove`. `attributes` names the
AD or Orchard fields involved, never their values.

| `outcome=` | Meaning | What to do |
|---|---|---|
| `success` | Done. | — |
| `invalid input` | The form was incomplete or invalid (missing current password, passwords that don't match, a phone number with letters, a file over 2 MB). The user saw the reason. | Nothing. |
| `rate limited` | Too many attempts in 15 minutes (3 binds per user for password, picture and contact together; 10 picture decodes). | Wait. |
| `refused` | The signed-in user's name can't be used for a bind, or the directory refused for another reason. | Check that the user is a directory user and the site log. |
| `bad current password` | The current password was wrong. It counts towards the domain's lockout. | Nothing; repeated ones may be worth a look. |
| `policy` | The new password doesn't meet the domain's password policy (length, complexity, history, minimum age). | Tell the user the policy. |
| `not allowed` | The domain doesn't allow the user to change this attribute (ACL). | Grant "self" write access in AD if the site should allow it. |
| `wrong account` | The bind wasn't the AD account linked to this Orchard user (SID check). Nothing was written. | Look into it: someone else's password, or an account renamed or re-created. |
| `not secure` | The password change needs LDAPS, and `UseLdaps` is false. | Use LDAPS. |
| `directory unavailable` | No domain controller answered. | As for the sign-in reason above. |
| `image missing` | No file was sent. | Nothing. |
| `image toolarge` | The file is over 2 MB. | Nothing. |
| `image wrongtype` | Not a JPEG or PNG. | Nothing. |
| `image toomanypixels` | Over 16 million pixels. | Nothing. |
| `image unreadable` | The file claims to be a JPEG or PNG but can't be decoded. | Nothing. |
| `image ok` | Never logged as a failure; listed for completeness. | — |
| `nothing to remove` | `site-picture-remove` with no picture set. | Nothing. |

## Start-up messages

Tor writes these to `Tor.Audit` when the tenant starts.

| Message | Level | What to do |
|---|---|---|
| `Tor configuration: <problem>; every directory sign-in is refused until it is fixed.` | Error | Fix the named setting. The problems are: `Tor:Domain is empty`, `Tor:NetBiosName is empty`, `Tor:Servers is empty or has an empty entry`, `Tor:TimeoutSeconds must be 1 to 60`, `Tor:MaxFailuresPerUser must be at least 1`, `Tor:MaxFailuresPerClient must be at least 1`, `Tor:FailureWindowMinutes must be at least 1`, `Tor:MaxSessionHours must be 1 to 720`. |
| `Tor configuration: UseLdaps is false, so sign-in uses LDAP on port 389 (signed and sealed) and the password change is refused.` | Warning | Use LDAPS unless you have a reason not to. |
| `Role mapping loaded: <count> entries (<group -> role, ...>); AllowAdministratorMapping=<true|false>` | Information | Check that it is the mapping you meant. |
| `Role mapping is empty: no directory account can sign in until GroupRoles is configured.` | Warning | Configure `GroupRoles`. |
| `Local accounts configured: <count>` | Information | The count only; names are never logged. |
| `LocalAccounts is empty: no local (break-glass) account can sign in, only directory accounts.` | Warning | Add a break-glass account unless you really want none. |
| `Tor compatibility: <problem>` | Warning | Orchard's login (`OrchardCore.Users`) is not a version this Tor was tested with, or its login action is missing. Tor still runs; check for a Tor release that supports your Orchard Core version, and see "Why Tor replaces the login action" in the README. |

## Other things that look like Tor problems

- **The login page answers 404 after a failed sign-in.** Tor sends the user back to `~/Login`. If your site
  moved Orchard's login page, that address doesn't exist.
- **"Disable local login" in Orchard's login settings doesn't stop directory users.** Tor's directory sign-in
  is not Orchard's local login and runs before that check. Disable the Tor feature to stop directory sign-in.
- **A directory user can't sign in after being renamed in AD.** The Orchard user keeps its first name. Their
  account page binds with that name, and the new name may be refused as `username belongs to an unlinked
  Orchard user` if someone else now has the old one. Rename the Orchard user to match.
- **Linked users have a random local password** they never see. If you turn on Orchard's Reset Password
  feature, or an OpenID password grant, a directory user could get around Tor that way. Keep those off for
  directory users.
- **Audit Trail shows "Login failed" without a linked user** after a wrong directory password. Tor raises
  Orchard's failure event with the typed name, because the bind fails before any Orchard user is looked up.
