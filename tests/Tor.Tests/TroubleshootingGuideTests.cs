// Copyright (c) 2026 Liam P. Ward. Licensed under the MIT License; see LICENSE in the repository root.
// SPDX-License-Identifier: MIT
// docs/TROUBLESHOOTING.md must mention every sign-in refusal reason, account-action outcome and Tor.Audit start-up
// message that the code can write. The texts are read from the source, so a new one fails here until the guide has it.
using System.Text.RegularExpressions;
using Tor.Account;
using Tor.Directory;
using Xunit;

namespace Tor.Tests;

public partial class TroubleshootingGuideTests
{
    private static readonly string Root = FindRoot();
    private static readonly string Guide = File.ReadAllText(Path.Combine(Root, "docs", "TROUBLESHOOTING.md"));

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Tor.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Tor.slnx not found above the test output.");
    }

    private static string Source(params string[] path) => File.ReadAllText(Path.Combine([Root, "src", "Tor", .. path]));

    // the fixed start of a text: an interpolated hole or a concatenation ends it
    private static string Fixed(string literal) => literal.Split('{', '(')[0].TrimEnd();

    public static TheoryData<string> SignInReasons()
    {
        var reasons = new SortedSet<string>(StringComparer.Ordinal);
        var filter = Source("Filters", "DirectoryLoginFilter.cs");
        var sync = Source("Services", "DirectoryUserSync.cs");

        // (refusal.Reason, refusal.Count) = ("...", ...)  and  refusal.Reason = "..."
        foreach (Match m in RefusalReason().Matches(filter))
        {
            reasons.Add(Fixed(m.Groups["text"].Value));
        }

        // the checks that return their reason, and the outcome descriptions
        foreach (Match m in ReturnedText().Matches(filter))
        {
            reasons.Add(Fixed(m.Groups["text"].Value));
        }

        foreach (Match m in SwitchText().Matches(filter))
        {
            reasons.Add(Fixed(m.Groups["text"].Value));
        }

        // FailAsync(typed, client, "local", "rate limited", ...) and _audit.Failure(..., "local login refused")
        foreach (Match m in FailureCall().Matches(filter))
        {
            reasons.Add(Fixed(m.Groups["text"].Value));
        }

        foreach (Match m in SyncRefusal().Matches(sync))
        {
            reasons.Add(Fixed(m.Groups["text"].Value));
        }

        reasons.Remove("");
        var data = new TheoryData<string>();
        foreach (var reason in reasons)
        {
            data.Add(reason);
        }

        return data;
    }

    public static TheoryData<string> ActionOutcomes()
    {
        var outcomes = new SortedSet<string>(StringComparer.Ordinal);
        foreach (Match m in RecordedOutcome().Matches(Source("Controllers", "AccountController.cs")))
        {
            outcomes.Add(m.Groups["text"].Value);
        }

        foreach (var outcome in Enum.GetValues<DirectoryWriteOutcome>())
        {
            outcomes.Add(AccountActions.AuditOutcome(outcome));
        }

        foreach (var picture in Enum.GetValues<PictureOutcome>())
        {
            outcomes.Add("image " + picture.ToString().ToLowerInvariant());
        }

        var data = new TheoryData<string>();
        foreach (var outcome in outcomes)
        {
            data.Add(outcome);
        }

        return data;
    }

    public static TheoryData<string> StartupMessages()
    {
        var messages = new SortedSet<string>(StringComparer.Ordinal);
        foreach (Match m in AuditLog().Matches(Source("Services", "RoleMappingLog.cs")))
        {
            messages.Add(Fixed(m.Groups["text"].Value));
        }

        foreach (Match m in OptionProblem().Matches(Source("Services", "TorOptionsCheck.cs")))
        {
            messages.Add(m.Groups["text"].Value);
        }

        var data = new TheoryData<string>();
        foreach (var message in messages)
        {
            data.Add(message);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(SignInReasons))]
    public void Every_sign_in_refusal_reason_is_in_the_guide(string reason) =>
        Assert.Contains("`" + reason, Guide, StringComparison.Ordinal);

    [Theory]
    [MemberData(nameof(ActionOutcomes))]
    public void Every_account_action_outcome_is_in_the_guide(string outcome) =>
        Assert.Contains("`" + outcome + "`", Guide, StringComparison.Ordinal);

    [Theory]
    [MemberData(nameof(StartupMessages))]
    public void Every_start_up_message_is_in_the_guide(string message) =>
        Assert.Contains(message, Guide, StringComparison.Ordinal);

    [Fact]
    public void The_lists_read_from_the_source_are_not_empty()
    {
        // a regular expression that stops matching after a refactoring must not make the other tests pass by default
        Assert.True(SignInReasons().Count >= 25, $"only {SignInReasons().Count} sign-in reasons found");
        Assert.True(ActionOutcomes().Count >= 15, $"only {ActionOutcomes().Count} account outcomes found");
        Assert.True(StartupMessages().Count >= 14, $"only {StartupMessages().Count} start-up messages found");
    }

    [GeneratedRegex("""refusal\.Reason(?:, refusal\.Count\) = \(|\s*=\s*)\$?"(?<text>[^"]+)""")]
    private static partial Regex RefusalReason();

    [GeneratedRegex("""(?:return|\?) \$?"(?<text>(?:Orchard|login form)[^"]+)""")]
    private static partial Regex ReturnedText();

    [GeneratedRegex("""DirectoryOutcome\.\w+ => "(?<text>[^"]+)""")]
    private static partial Regex SwitchText();

    [GeneratedRegex("""(?:FailAsync\(typed, client, "\w+"|_audit\.Failure\([^,]+, [^,]+, "\w+"), "(?<text>[^"]+)""")]
    private static partial Regex FailureCall();

    [GeneratedRegex("""return \(null, "(?<text>[^"]+)""")]
    private static partial Regex SyncRefusal();

    [GeneratedRegex("""RecordAsync\(user, client, "[\w-]+", [^;]*?"(?<text>[a-z ]+)"\);""")]
    private static partial Regex RecordedOutcome();

    [GeneratedRegex("""_audit\.Log\w+\(\s*"(?<text>[^"]+)""")]
    private static partial Regex AuditLog();

    [GeneratedRegex("""problems\.Add\(\$?"(?<text>[^"{]+)""")]
    private static partial Regex OptionProblem();
}
