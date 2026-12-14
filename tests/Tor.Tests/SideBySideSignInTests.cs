// Copyright (c) 2026 Liam P. Ward. Licensed under the MIT License; see LICENSE in the repository root.
// SPDX-License-Identifier: MIT
// The directory sign-in next to Orchard Core's own AccountController.LoginPOST (the real one, from the
// OrchardCore.Users package), both driven through the same login-form event subscriber. When an Orchard
// upgrade changes the order or the overloads of its login events, or its return-URL rule, a test here
// fails. Where Tor differs on purpose, the test says so and pins the difference.
using System.Reflection;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Localization;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OrchardCore.DisplayManagement;
using OrchardCore.DisplayManagement.ModelBinding;
using OrchardCore.DisplayManagement.Notify;
using OrchardCore.Settings;
using OrchardCore.Users;
using OrchardCore.Users.Controllers;
using OrchardCore.Users.Events;
using OrchardCore.Users.Models;
using OrchardCore.Users.Services;
using Tor.Directory;
using Tor.Filters;
using Tor.Services;
using Xunit;
using SignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace Tor.Tests;

public class SideBySideSignInTests
{
    private const string Password = "Pa55-word-never-logged!";

    public enum Outcome
    {
        Success,
        BadPassword,
        UnknownUser,
        UnknownUserNotReadable,
        LoginFormError,
        ValidationRefused,
        LockedOut,
        Disabled,
        NotAllowed,
    }

    /// <summary>The login-form events in the order they were raised, with the overload and the name.</summary>
    private sealed class Recorder : ILoginFormEvent
    {
        public bool ReportError { get; set; }

        public bool RefuseValidation { get; set; }

        public List<string> Calls { get; } = [];

        public Task LoggingInAsync(string userName, Action<string, string> reportError)
        {
            Calls.Add("LoggingIn(" + userName + ")");
            if (ReportError)
            {
                reportError("", "The captcha was not solved.");
            }

            return Task.CompletedTask;
        }

        public Task<IActionResult> ValidatingLoginAsync(IUser user)
        {
            Calls.Add("ValidatingLogin(" + user.UserName + ")");
            return Task.FromResult<IActionResult>(RefuseValidation ? new RedirectResult("~/elsewhere") : null!);
        }

        public Task LoggedInAsync(IUser user)
        {
            Calls.Add("LoggedIn(" + user.UserName + ")");
            return Task.CompletedTask;
        }

        public Task IsLockedOutAsync(IUser user)
        {
            Calls.Add("IsLockedOut(" + user.UserName + ")");
            return Task.CompletedTask;
        }

        public Task LoggingInFailedAsync(string userName)
        {
            Calls.Add("LoggingInFailed(name " + userName + ")");
            return Task.CompletedTask;
        }

        public Task LoggingInFailedAsync(IUser user)
        {
            Calls.Add("LoggingInFailed(user " + user.UserName + ")");
            return Task.CompletedTask;
        }

        public Task<IActionResult> LoggingInAsync() => Task.FromResult<IActionResult>(null!);
    }

    /// <summary>Orchard's SignInManager with the password check answered by the test.</summary>
    private sealed class ChosenSignInManager : SignInManager<IUser>
    {
        public ChosenSignInManager(UserManager<IUser> users, IHttpContextAccessor accessor)
            : base(users, accessor, new UserClaimsPrincipalFactory<IUser>(users, Microsoft.Extensions.Options.Options.Create(new IdentityOptions())),
                Microsoft.Extensions.Options.Options.Create(new IdentityOptions()), NullLogger<SignInManager<IUser>>.Instance, null!, null!)
        {
        }

        public SignInResult Result { get; set; } = SignInResult.Success;

        public override Task<SignInResult> CheckPasswordSignInAsync(IUser user, string password, bool lockoutOnFailure) =>
            Task.FromResult(Result);

        public override Task<SignInResult> PasswordSignInAsync(IUser user, string password, bool isPersistent, bool lockoutOnFailure) =>
            Task.FromResult(Result);
    }

    /// <summary>The login form as Orchard's display driver would bind it from the POST.</summary>
    private sealed class FilledLoginForm : IDisplayManager<LoginForm>
    {
        public Task<IShape> UpdateEditorAsync(LoginForm model, IUpdateModel updater, bool isNew, string groupId = "", string htmlPrefix = "")
        {
            model.UserName = "alice";
            model.Password = Password;
            return Task.FromResult<IShape>(null!);
        }

        public Task<IShape> BuildDisplayAsync(LoginForm model, IUpdateModel updater, string displayType = "", string groupId = "") =>
            throw new NotSupportedException();

        public Task<IShape> BuildEditorAsync(LoginForm model, IUpdateModel updater, bool isNew, string groupId = "", string htmlPrefix = "") =>
            throw new NotSupportedException();
    }

    private sealed class ModelAccessor : IUpdateModelAccessor
    {
        public IUpdateModel ModelUpdater { get; set; } = null!;
    }

    private sealed class NoTempData : ITempDataProvider
    {
        public IDictionary<string, object> LoadTempData(HttpContext context) => new Dictionary<string, object>();

        public void SaveTempData(HttpContext context, IDictionary<string, object> values)
        {
        }
    }

    private sealed class PlainStringLocalizer<T> : IStringLocalizer<T>
    {
        public LocalizedString this[string name] => new(name, name);

        public LocalizedString this[string name, params object[] arguments] => new(name, string.Format(name, arguments));

        public IEnumerable<LocalizedString> GetAllStrings(bool includeParentCultures) => [];
    }

    /// <summary>
    /// Answers each interface call with the test's function, for the Orchard services the login only
    /// touches in one or two places. Public and not sealed because DispatchProxy derives from it.
    /// </summary>
    public class Stub<T> : DispatchProxy where T : class
    {
        private Func<MethodInfo, object?[]?, object?> _answer = (m, _) => throw new NotSupportedException(m.Name);

        public static T Create(Func<MethodInfo, object?[]?, object?> answer)
        {
            var proxy = DispatchProxy.Create<T, Stub<T>>();
            ((Stub<T>)(object)proxy)._answer = answer;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => _answer(targetMethod!, args);
    }

    /// <summary>One outcome, arranged once for each side; the same event subscribers on both.</summary>
    private sealed class SideBySide
    {
        private readonly Outcome _outcome;
        private readonly IServiceProvider _services;
        private readonly HttpContext _http;

        public SideBySide(Outcome outcome)
        {
            _outcome = outcome;
            _http = new DefaultHttpContext();

            var services = new ServiceCollection();
            services.AddOptions();
            services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = _http });
            services.AddSingleton<ITempDataDictionaryFactory>(new TempDataDictionaryFactory(new NoTempData()));
            services.AddSingleton(typeof(IStringLocalizer<>), typeof(PlainStringLocalizer<>));
            // the disabled-user subscriber signs the user out before it answers
            services.AddSingleton(Stub<IAuthenticationService>.Create((m, _) => m.Name == nameof(IAuthenticationService.SignOutAsync)
                ? Task.CompletedTask
                : throw new NotSupportedException(m.Name)));
            _services = services.BuildServiceProvider();
            _http.RequestServices = _services;

            Recorder.ReportError = outcome == Outcome.LoginFormError;
            Recorder.RefuseValidation = outcome == Outcome.ValidationRefused;
            Alice.IsEnabled = outcome != Outcome.Disabled;

            // Orchard 3.0.1 refuses a disabled user from a ValidatingLoginAsync subscriber of its own; it is
            // registered on both sides, after the recorder, so the recorder still sees the call
            var disabledUserEvent = typeof(AccountController).Assembly.GetType("OrchardCore.Users.Handlers.DisabledUserLoginFormEvent", throwOnError: true)!;
            Events = [Recorder, (ILoginFormEvent)ActivatorUtilities.CreateInstance(_services, disabledUserEvent)];
        }

        public User Alice { get; } = new() { UserId = "user-1", UserName = "alice", IsEnabled = true };

        public Recorder Recorder { get; } = new();

        public IReadOnlyList<ILoginFormEvent> Events { get; }

        public FakeNotifier OrchardNotifier { get; } = new();

        public FakeNotifier TorNotifier { get; } = new();

        public AccountController? Controller { get; private set; }

        /// <summary>Orchard's own LoginPOST; the events it raised.</summary>
        public async Task<(IActionResult Result, List<string> Events)> OrchardAsync(string? returnUrl = null)
        {
            Recorder.Calls.Clear();

            var users = new UserManager<IUser>(Stub<IUserStore<IUser>>.Create((m, _) => throw new NotSupportedException(m.Name)),
                null!, null!, null!, null!, null!, null!, null!, NullLogger<UserManager<IUser>>.Instance);
            var signIn = new ChosenSignInManager(users, _services.GetRequiredService<IHttpContextAccessor>())
            {
                Result = _outcome switch
                {
                    Outcome.BadPassword => SignInResult.Failed,
                    Outcome.LockedOut => SignInResult.LockedOut,
                    Outcome.NotAllowed => SignInResult.NotAllowed,
                    _ => SignInResult.Success,
                },
            };

            var unknown = _outcome is Outcome.UnknownUser or Outcome.UnknownUserNotReadable;
            var userService = Stub<IUserService>.Create((m, _) => m.Name == nameof(IUserService.GetUserAsync)
                ? Task.FromResult<IUser>(unknown ? null! : Alice)
                : throw new NotSupportedException(m.Name));

            // a site with no stored login settings: Orchard's defaults (local login on, no "Remember me")
            var site = Stub<ISite>.Create((m, _) => m.Name == "GetOrCreate" && m.IsGenericMethod
                ? Activator.CreateInstance(m.ReturnType)
                : throw new NotSupportedException(m.Name));
            var siteService = Stub<ISiteService>.Create((m, _) => m.Name == nameof(ISiteService.GetSiteSettingsAsync)
                ? Task.FromResult<ISite>(site)
                : throw new NotSupportedException(m.Name));

            var action = new ActionContext(_http, new RouteData(), new ControllerActionDescriptor());
            Controller = new AccountController(
                userService,
                signIn,
                users,
                NullLogger<AccountController>.Instance,
                siteService,
                new FakeLocalizer<AccountController>(),
                new PlainStringLocalizer<AccountController>(),
                Events,
                Options.Create(new RegistrationOptions()),
                OrchardNotifier,
                new FilledLoginForm(),
                new ModelAccessor())
            {
                ControllerContext = new ControllerContext(action),
                Url = new UrlHelper(action),
                TempData = new TempDataDictionary(_http, new NoTempData()),
            };

            var result = await Controller.LoginPOST(returnUrl!);
            return (result, [.. Recorder.Calls]);
        }

        /// <summary>Tor's directory sign-in for the same outcome; the events it raised.</summary>
        public async Task<(IActionResult Result, List<string> Events)> TorAsync(string? returnUrl = null)
        {
            Recorder.Calls.Clear();

            var journal = new Journal();
            var directory = new FakeDirectory(journal);
            var sync = new FakeSync(journal) { User = Alice };
            var orchard = new FakeOrchard(journal);
            switch (_outcome)
            {
                // a name the domain does not know fails the bind like a wrong password (LDAP result 49)
                case Outcome.BadPassword or Outcome.UnknownUser: directory.Result = new DirectoryResult(DirectoryOutcome.BadCredentials); break;
                case Outcome.UnknownUserNotReadable: directory.Result = new DirectoryResult(DirectoryOutcome.NotFound); break;
                case Outcome.LockedOut: orchard.LockedOut = true; break;
                case Outcome.NotAllowed: orchard.CanSignIn = false; break;
            }

            var options = new TorOptions { Domain = "corp.example.com", NetBiosName = "CORP", Servers = ["dc.invalid"] };
            var log = new ListLogger();
            var filter = new DirectoryLoginFilter(
                Options.Create(options),
                directory,
                sync,
                new LoginThrottle(Options.Create(options), TimeProvider.System),
                new SignInAudit(log),
                orchard,
                Events,
                [],
                new ListLogger<DirectoryLoginFilter>(log),
                TorNotifier,
                new FakeLocalizer<DirectoryLoginFilter>());

            var result = await filter.SignInDirectoryAsync("alice", Password, "192.0.2.10", returnUrl);
            return (result, [.. Recorder.Calls]);
        }
    }

    public static TheoryData<Outcome> SameEvents() =>
    [
        Outcome.Success,
        Outcome.UnknownUser,
        Outcome.UnknownUserNotReadable,
        Outcome.LoginFormError,
        Outcome.NotAllowed,
    ];

    public static TheoryData<Outcome> Failures() => [.. Enum.GetValues<Outcome>().Where(o => o != Outcome.Success)];

    [Theory]
    [MemberData(nameof(SameEvents))]
    public async Task Login_form_events_are_raised_as_Orchards_login_raises_them(Outcome outcome)
    {
        var run = new SideBySide(outcome);

        var orchard = await run.OrchardAsync();
        var tor = await run.TorAsync();

        Assert.NotEmpty(orchard.Events);
        Assert.Equal(orchard.Events, tor.Events);
    }

    [Fact]
    public async Task Success_raises_the_same_events_in_the_same_order()
    {
        var run = new SideBySide(Outcome.Success);

        Assert.Equal(["LoggingIn(alice)", "ValidatingLogin(alice)", "LoggedIn(alice)"], (await run.OrchardAsync()).Events);
        Assert.Equal(["LoggingIn(alice)", "ValidatingLogin(alice)", "LoggedIn(alice)"], (await run.TorAsync()).Events);
    }

    [Fact]
    public async Task An_unknown_name_raises_the_name_overload_of_the_failure_event_on_both_sides()
    {
        var run = new SideBySide(Outcome.UnknownUser);

        Assert.Equal(["LoggingIn(alice)", "LoggingInFailed(name alice)"], (await run.OrchardAsync()).Events);
        Assert.Equal(["LoggingIn(alice)", "LoggingInFailed(name alice)"], (await run.TorAsync()).Events);
    }

    [Fact]
    public async Task A_bad_password_raises_the_name_overload_where_Orchard_raises_the_user_overload()
    {
        // Intentional: the bind decides before Tor looks up any Orchard user, so a wrong password and an
        // unknown name are the same failure, reported by name. Orchard checks the password of a user it has.
        var run = new SideBySide(Outcome.BadPassword);

        Assert.Equal(["LoggingIn(alice)", "LoggingInFailed(user alice)"], (await run.OrchardAsync()).Events);
        Assert.Equal(["LoggingIn(alice)", "LoggingInFailed(name alice)"], (await run.TorAsync()).Events);
    }

    [Fact]
    public async Task A_locked_out_user_also_raises_the_failure_event()
    {
        // Intentional: Tor raises the failure event once for every failure; Orchard raises only IsLockedOutAsync
        var run = new SideBySide(Outcome.LockedOut);

        Assert.Equal(["LoggingIn(alice)", "IsLockedOut(alice)"], (await run.OrchardAsync()).Events);
        Assert.Equal(["LoggingIn(alice)", "IsLockedOut(alice)", "LoggingInFailed(user alice)"], (await run.TorAsync()).Events);
    }

    [Fact]
    public async Task A_validation_refusal_raises_the_failure_event_instead_of_answering_with_the_subscribers_result()
    {
        // Intentional: Orchard returns the subscriber's own answer (here a redirect) and raises nothing more;
        // Tor gives the one failure answer and raises the failure event
        var run = new SideBySide(Outcome.ValidationRefused);

        var orchard = await run.OrchardAsync();
        var tor = await run.TorAsync();

        Assert.Equal(["LoggingIn(alice)", "ValidatingLogin(alice)"], orchard.Events);
        Assert.Equal("~/elsewhere", Assert.IsType<RedirectResult>(orchard.Result).Url);
        Assert.Equal(["LoggingIn(alice)", "ValidatingLogin(alice)", "LoggingInFailed(user alice)"], tor.Events);
        Assert.Equal("~/Login", Assert.IsType<LocalRedirectResult>(tor.Result).Url);
    }

    [Fact]
    public async Task A_disabled_user_is_refused_before_the_validation_subscribers_run()
    {
        // Intentional: Orchard refuses a disabled user from its own ValidatingLoginAsync subscriber, which
        // answers with its own message; Tor checks IsEnabled first, so that subscriber never runs
        var run = new SideBySide(Outcome.Disabled);

        var orchard = await run.OrchardAsync();
        var tor = await run.TorAsync();

        Assert.Equal(["LoggingIn(alice)", "ValidatingLogin(alice)"], orchard.Events);
        Assert.IsNotType<ViewResult>(orchard.Result);
        Assert.Equal(["LoggingIn(alice)", "LoggingInFailed(user alice)"], tor.Events);
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task Every_failure_gives_one_answer_where_Orchard_answers_in_its_own_ways(Outcome outcome)
    {
        // Intentional: Tor's one failure answer (a redirect to the login page and the generic message), so
        // the answer never tells the causes apart. Orchard shows its view again with the cause's own message
        // or, for a validation refusal or a disabled user, returns that subscriber's answer.
        var run = new SideBySide(outcome);

        var orchard = await run.OrchardAsync();
        var tor = await run.TorAsync();

        Assert.Equal("~/Login", Assert.IsType<LocalRedirectResult>(tor.Result).Url);
        Assert.Equal([(NotifyType.Error, "Invalid login attempt.")], run.TorNotifier.Messages);

        Assert.Empty(run.OrchardNotifier.Messages);
        if (outcome is Outcome.ValidationRefused or Outcome.Disabled)
        {
            Assert.IsNotType<ViewResult>(orchard.Result);
            return;
        }

        Assert.IsType<ViewResult>(orchard.Result);
        var errors = run.Controller!.ModelState[string.Empty]!.Errors.Select(e => e.ErrorMessage);
        Assert.Contains(outcome switch
        {
            Outcome.LockedOut => "The account is locked out",
            Outcome.LoginFormError => "The captcha was not solved.",
            _ => "Invalid login attempt.",
        }, errors);
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task No_failure_raises_a_success_event_on_either_side(Outcome outcome)
    {
        var run = new SideBySide(outcome);

        Assert.DoesNotContain("LoggedIn(alice)", (await run.OrchardAsync()).Events);
        Assert.DoesNotContain("LoggedIn(alice)", (await run.TorAsync()).Events);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("/x")]
    [InlineData("//evil")]
    [InlineData("~/a")]
    [InlineData("https://evil")]
    [InlineData("/\\evil")]
    [InlineData("/docs?page=2")]
    public async Task Success_redirects_where_Orchard_redirects(string? returnUrl)
    {
        var run = new SideBySide(Outcome.Success);

        var orchard = await run.OrchardAsync(returnUrl);
        var tor = await run.TorAsync(returnUrl);

        // the same target; Tor's is a LocalRedirectResult, which checks the address again when it runs
        Assert.Equal(Assert.IsType<RedirectResult>(orchard.Result).Url, Assert.IsType<LocalRedirectResult>(tor.Result).Url);
    }

    [Fact]
    public async Task Only_local_return_addresses_are_followed_on_either_side()
    {
        var run = new SideBySide(Outcome.Success);

        Assert.Equal("/x", Assert.IsType<RedirectResult>((await run.OrchardAsync("/x")).Result).Url);
        Assert.Equal("~/", Assert.IsType<RedirectResult>((await run.OrchardAsync("//evil")).Result).Url);
        Assert.Equal("/x", Assert.IsType<LocalRedirectResult>((await run.TorAsync("/x")).Result).Url);
        Assert.Equal("~/", Assert.IsType<LocalRedirectResult>((await run.TorAsync("//evil")).Result).Url);
    }
}
