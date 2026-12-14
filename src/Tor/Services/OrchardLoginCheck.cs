// Copyright (c) 2026 Liam P. Ward. Licensed under the MIT License; see LICENSE in the repository root.
// SPDX-License-Identifier: MIT
using System.Reflection;

namespace Tor.Services;

/// <summary>
/// Tor follows the sequence of Orchard's own login action (AccountController.LoginPOST in OrchardCore.Users) for the
/// Orchard Core versions it was tested with. A different version may have changed that sequence, so it is logged as a
/// warning at start-up; it never stops the site. See "Why Tor replaces the login action" in the README.
/// </summary>
public static class OrchardLoginCheck
{
    /// <summary>The lowest OrchardCore.Users version Tor was tested with.</summary>
    public static readonly Version TestedFrom = new(3, 0, 1);

    /// <summary>The first OrchardCore.Users version Tor was not tested with.</summary>
    public static readonly Version TestedBelow = new(3, 1, 0);

    internal const string AssemblyName = "OrchardCore.Users";
    internal const string ControllerName = "OrchardCore.Users.Controllers.AccountController";
    internal const string ActionName = "LoginPOST";

    /// <summary>A sentence describing the problem, or null when Orchard's login is a tested version.</summary>
    public static string? Problem(IEnumerable<Assembly> loaded)
    {
        var users = loaded.FirstOrDefault(a => a.GetName().Name == AssemblyName);
        if (users is null)
        {
            // the Users module is not loaded yet or not at all: nothing to compare
            return null;
        }

        var version = VersionOf(users);
        if (version is null || version < TestedFrom || version >= TestedBelow)
        {
            return $"{AssemblyName} is version {version?.ToString() ?? "unknown"}; Tor's sign-in was tested with {TestedFrom} up to, not including, {TestedBelow}. Check the release notes for a Tor version that supports it.";
        }

        if (users.GetType(ControllerName)?.GetMethod(ActionName) is null)
        {
            return $"{ControllerName}.{ActionName} was not found, so Tor's directory sign-in cannot run.";
        }

        return null;
    }

    /// <summary>The package version (informational version without build metadata), else the assembly version.</summary>
    internal static Version? VersionOf(Assembly assembly)
    {
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (informational is not null)
        {
            var plain = informational.Split('+', '-')[0];
            if (Version.TryParse(plain, out var parsed))
            {
                return Normalize(parsed);
            }
        }

        return assembly.GetName().Version is { } v ? Normalize(v) : null;
    }

    private static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(v.Build, 0));
}
