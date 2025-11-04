using System.Threading.Tasks;
using Xunit;
using FluentAssertions;
using MySafeVault.Services;
using MySafeVault.Models;

namespace MySafeVault.Tests;

public class AuthManagerTests
{
    [Fact]
    public async Task RegisterAndValidateUser_ShouldSucceed()
    {
        var repo = new InMemoryUserRepository();
        var hasher = new MySafeVault.Services.PasswordHasher();
        var auth = new InMemoryAuthManager(repo, hasher);

        var username = "testuser";
        var email = "test@example.com";
        var password = "Secret!234";

        var created = await auth.RegisterLocalUserAsync(username, email, password);
        created.Should().NotBeNull();
        created!.Username.Should().Be(username);

        var validated = await auth.ValidateCredentialsAsync(username, password);
        validated.Should().NotBeNull();
        validated!.Username.Should().Be(username);
    }

    [Fact]
    public async Task InvalidLogin_ShouldReturnNull()
    {
        var repo = new InMemoryUserRepository();
        var hasher = new MySafeVault.Services.PasswordHasher();
        var auth = new InMemoryAuthManager(repo, hasher);

        var username = "nouser";
        var password = "badpass";

        var validated = await auth.ValidateCredentialsAsync(username, password);
        validated.Should().BeNull();
    }

    [Fact]
    public async Task DuplicateRegister_ShouldReturnNull()
    {
        var repo = new InMemoryUserRepository();
        var hasher = new MySafeVault.Services.PasswordHasher();
        var auth = new InMemoryAuthManager(repo, hasher);

        var username = "dupuser";
        var email = "dup@example.com";
        var password = "Password123!";

        var first = await auth.RegisterLocalUserAsync(username, email, password);
        first.Should().NotBeNull();

        var second = await auth.RegisterLocalUserAsync(username, email, password);
        second.Should().BeNull();
    }
}