using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Xunit;
using FluentAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using System.Collections.Generic;

namespace MySafeVault.Tests;

public class IntegrationAuthTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public IntegrationAuthTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task AccessAdmin_WithoutLogin_ShouldRedirectToLogin()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var resp = await client.GetAsync("/admin");
        resp.StatusCode.Should().Be(HttpStatusCode.Redirect);
        resp.Headers.Location?.OriginalString.Should().Contain("/login");
    }

    [Fact]
    public async Task RegularUser_AccessAdmin_ShouldBeForbidden()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        // Register regular user
        var regForm = new Dictionary<string, string>
        {
            ["username"] = "regular",
            ["email"] = "regular@example.com",
            ["password"] = "RegPass123!"
        };
        var regResp = await client.PostAsync("/register", new FormUrlEncodedContent(regForm));
        regResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login
        var loginForm = new Dictionary<string, string>
        {
            ["username"] = "regular",
            ["password"] = "RegPass123!"
        };
        var loginResp = await client.PostAsync("/login", new FormUrlEncodedContent(loginForm));
        // Should redirect to /admin on success
        loginResp.StatusCode.Should().Be(HttpStatusCode.Redirect);

        // Attempt to access admin
        var adminResp = await client.GetAsync("/admin");
        // Authenticated but not in Admin role => 403 Forbidden
        adminResp.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task AdminUser_CanAccessAdmin()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        // Register admin user (username 'admin' gets Admin role in the implementation)
        var regForm = new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["email"] = "admin@test.com",
            ["password"] = "AdminPass123!"
        };
        var regResp = await client.PostAsync("/register", new FormUrlEncodedContent(regForm));
        regResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login
        var loginForm = new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["password"] = "AdminPass123!"
        };
        var loginResp = await client.PostAsync("/login", new FormUrlEncodedContent(loginForm));
        loginResp.StatusCode.Should().Be(HttpStatusCode.Redirect);

        // Access admin
        var adminResp = await client.GetAsync("/admin");
        adminResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var body = await adminResp.Content.ReadAsStringAsync();
        body.Should().Contain("Admin dashboard");
        body.Should().Contain("Your roles");
    }
}