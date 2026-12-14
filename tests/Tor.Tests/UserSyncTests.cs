// Copyright (c) 2026 Liam P. Ward. Licensed under the MIT License; see LICENSE in the repository root.
// SPDX-License-Identifier: MIT
// DirectoryUserSync with an in-memory user manager: creating and linking the Orchard user, and the roles the mapping
// manages when a sign-in is refused.
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using OrchardCore.Security.Services;
using OrchardCore.Users;
using OrchardCore.Users.Models;
using OrchardCore.Users.Services;
using Tor.Directory;
using Tor.Services;
using Xunit;
using static Tor.Tests.SideBySideSignInTests;

namespace Tor.Tests;

public class UserSyncTests
{
    private const string Sid = "S-1-5-21-1-2-3-1001";

    /// <summary>Just enough of Orchard's user manager: users in a list, logins, roles and claims, a unique email.</summary>
    private sealed class MemoryUsers : UserManager<IUser>
    {
        public List<User> Stored { get; } = [];
        public bool FailLink { get; set; }

        public MemoryUsers()
            : base(Stub<IUserStore<IUser>>.Create((m, _) => throw new NotSupportedException(m.Name)), null!, null!, null!, null!, null!, null!, null!, null!)
        {
        }

        public override Task<IUser?> FindByLoginAsync(string loginProvider, string providerKey) =>
            Task.FromResult<IUser?>(Stored.FirstOrDefault(u => u.LoginInfos.Any(l => l.LoginProvider == loginProvider && l.ProviderKey == providerKey)));

        public override Task<IUser?> FindByNameAsync(string userName) =>
            Task.FromResult<IUser?>(Stored.FirstOrDefault(u => string.Equals(u.UserName, userName, StringComparison.OrdinalIgnoreCase)));

        public override Task<IUser?> FindByEmailAsync(string email) =>
            Task.FromResult<IUser?>(Stored.FirstOrDefault(u => string.Equals(u.Email, email, StringComparison.OrdinalIgnoreCase)));

        public override Task<IdentityResult> AddLoginAsync(IUser user, UserLoginInfo login)
        {
            if (FailLink)
            {
                return Task.FromResult(IdentityResult.Failed());
            }

            ((User)user).LoginInfos.Add(login);
            return Task.FromResult(IdentityResult.Success);
        }

        public override Task<IdentityResult> DeleteAsync(IUser user)
        {
            Stored.Remove((User)user);
            return Task.FromResult(IdentityResult.Success);
        }

        public override Task<IList<string>> GetRolesAsync(IUser user) => Task.FromResult<IList<string>>([.. ((User)user).RoleNames]);

        public override Task<IdentityResult> RemoveFromRolesAsync(IUser user, IEnumerable<string> roles)
        {
            var names = ((User)user).RoleNames; foreach (var role in names.Where(r => roles.Contains(r, StringComparer.OrdinalIgnoreCase)).ToList()) { names.Remove(role); }
            return Task.FromResult(IdentityResult.Success);
        }

        public override Task<IdentityResult> AddToRolesAsync(IUser user, IEnumerable<string> roles)
        {
            foreach (var role in roles) { ((User)user).RoleNames.Add(role); }
            return Task.FromResult(IdentityResult.Success);
        }

        public override Task<IdentityResult> SetEmailAsync(IUser user, string? email)
        {
            if (Stored.Any(x => x != user && string.Equals(x.Email, email, StringComparison.OrdinalIgnoreCase)))
            {
                return Task.FromResult(IdentityResult.Failed());
            }

            ((User)user).Email = email;
            return Task.FromResult(IdentityResult.Success);
        }

        public override Task<IList<Claim>> GetClaimsAsync(IUser user) => Task.FromResult<IList<Claim>>([]);

        public override Task<IdentityResult> AddClaimAsync(IUser user, Claim claim) => Task.FromResult(IdentityResult.Success);

        // Orchard's rule as far as these tests need it: the email must not belong to another user
        public IUser? Create(IUser user, Action<string, string> reportError)
        {
            var u = (User)user;
            if (Stored.Any(x => string.Equals(x.Email, u.Email, StringComparison.OrdinalIgnoreCase)))
            {
                reportError("Email", "A user with the same email address already exists.");
                return null;
            }

            Stored.Add(u);
            return u;
        }
    }

    private sealed class Rig
    {
        public MemoryUsers Users { get; } = new();

        public DirectoryUserSync Sync()
        {
            var userService = Stub<IUserService>.Create((m, args) => m.Name == nameof(IUserService.CreateUserAsync)
                ? Task.FromResult(Users.Create((IUser)args![0]!, (Action<string, string>)args[2]!))
                : throw new NotSupportedException(m.Name));
            var roleService = Stub<IRoleService>.Create((m, args) => m.Name switch
            {
                nameof(IRoleService.GetNormalizedRoleNamesAsync) => Task.FromResult<IEnumerable<string>>(["MEMBERS", "GUESTS", "ADMINISTRATOR"]),
                nameof(IRoleService.IsAdminRoleAsync) => ValueTask.FromResult(string.Equals((string)args![0]!, "Administrator", StringComparison.OrdinalIgnoreCase)),
                _ => throw new NotSupportedException(m.Name),
            });
            var mapper = new RoleMapper(new Dictionary<string, string> { ["Web-Members"] = "Members", ["Web-Guests"] = "Guests" });
            return new DirectoryUserSync(Users, userService, mapper, roleService, new ListLogger<DirectoryUserSync>(new ListLogger()));
        }

        public User Linked(params string[] roles)
        {
            var user = new User { UserId = "u1", UserName = "alice", Email = "alice@corp.example.com", IsEnabled = true, RoleNames = [.. roles] };
            user.LoginInfos.Add(new UserLoginInfo(DirectoryUserSync.LoginProvider, Sid, "Active Directory"));
            Users.Stored.Add(user);
            return user;
        }
    }

    private static DirectoryResult Account(params string[] groups) =>
        new(DirectoryOutcome.Success, Sid, "alice", "alice@corp.example.com", "Alice", "alice@corp.example.com", groups, "LDAPS 636, Negotiate");

    [Fact]
    public async Task A_new_user_is_created_and_linked()
    {
        var r = new Rig();

        var (user, reason) = await r.Sync().SyncAsync(Account("Web-Members"));

        Assert.Null(reason);
        Assert.Equal("alice", user!.UserName);
        Assert.Equal(["Members"], user.RoleNames);
        Assert.Contains(user.LoginInfos, l => l.ProviderKey == Sid);
    }

    [Fact]
    public async Task A_new_user_whose_email_is_taken_gets_the_placeholder_address()
    {
        var r = new Rig();
        r.Users.Stored.Add(new User { UserId = "other", UserName = "alice-adm", Email = "alice@corp.example.com", IsEnabled = true });

        var (user, reason) = await r.Sync().SyncAsync(Account("Web-Members"));

        Assert.Null(reason);
        Assert.Equal("alice@invalid", user!.Email);
    }

    [Fact]
    public async Task A_user_whose_link_fails_is_removed_again()
    {
        var r = new Rig();
        r.Users.FailLink = true;

        var (user, reason) = await r.Sync().SyncAsync(Account("Web-Members"));

        Assert.Null(user);
        Assert.Equal("SID could not be stored", reason);
        Assert.Empty(r.Users.Stored);

        // the next sign-in is not blocked as an unlinked user
        r.Users.FailLink = false;
        Assert.NotNull((await r.Sync().SyncAsync(Account("Web-Members"))).User);
    }

    [Fact]
    public async Task A_user_who_left_every_managed_group_loses_the_managed_roles()
    {
        var r = new Rig();
        var user = r.Linked("Members", "Editor");

        var (signedIn, reason) = await r.Sync().SyncAsync(Account("Domain Users"));

        Assert.Null(signedIn);
        Assert.Equal("not in a managed group", reason);
        Assert.Equal(["Editor"], user.RoleNames);
    }

    [Fact]
    public async Task A_disabled_Orchard_user_is_refused_and_keeps_only_the_roles_the_groups_give()
    {
        var r = new Rig();
        var user = r.Linked("Members", "Guests", "Editor");
        user.IsEnabled = false;

        var (signedIn, reason) = await r.Sync().SyncAsync(Account("Web-Guests"));

        Assert.Null(signedIn);
        Assert.Equal("Orchard user disabled", reason);
        Assert.Equal(["Guests", "Editor"], user.RoleNames);
    }
}
