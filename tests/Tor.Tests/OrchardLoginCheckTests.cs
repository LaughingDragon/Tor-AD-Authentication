// Copyright (c) 2026 Liam P. Ward. Licensed under the MIT License; see LICENSE in the repository root.
// SPDX-License-Identifier: MIT
// The start-up warning when Orchard's login is not a version Tor was tested with.
using System.Reflection;
using System.Reflection.Emit;
using Tor.Services;
using Xunit;

namespace Tor.Tests;

public class OrchardLoginCheckTests
{
    private static Assembly StandIn(string version, bool withLoginAction = true)
    {
        var builder = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("OrchardCore.Users"), AssemblyBuilderAccess.Run);
        builder.SetCustomAttribute(new CustomAttributeBuilder(typeof(AssemblyInformationalVersionAttribute).GetConstructor([typeof(string)])!, [version]));
        var type = builder.DefineDynamicModule("m").DefineType("OrchardCore.Users.Controllers.AccountController", TypeAttributes.Public);
        if (withLoginAction)
        {
            type.DefineMethod("LoginPOST", MethodAttributes.Public, typeof(void), Type.EmptyTypes).GetILGenerator().Emit(OpCodes.Ret);
        }

        type.CreateType();
        return builder;
    }

    [Theory]
    [InlineData("3.0.1")]
    [InlineData("3.0.1+0123456789abcdef")]
    [InlineData("3.0.2")]
    public void A_tested_version_gives_no_warning(string version) =>
        Assert.Null(OrchardLoginCheck.Problem([StandIn(version)]));

    [Theory]
    [InlineData("3.0.0")]
    [InlineData("3.1.0")]
    [InlineData("3.1.0-preview.1")]
    [InlineData("4.0.0")]
    [InlineData("2.2.1")]
    public void Another_version_gives_a_warning_that_names_it(string version)
    {
        var problem = OrchardLoginCheck.Problem([StandIn(version)]);

        Assert.NotNull(problem);
        Assert.Contains(version.Split('-')[0], problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_login_action_gives_a_warning() =>
        Assert.Contains("LoginPOST was not found", OrchardLoginCheck.Problem([StandIn("3.0.1", withLoginAction: false)]), StringComparison.Ordinal);

    [Fact]
    public void Without_the_Users_module_there_is_nothing_to_say() =>
        Assert.Null(OrchardLoginCheck.Problem([typeof(OrchardLoginCheck).Assembly]));
}
