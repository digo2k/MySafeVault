using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading.Tasks;
using MySafeVault.Models;
using MySafeVault.Utils;

namespace MySafeVault.Services
{
    /// <summary>
    /// Simple in-memory auth manager that stores password hashes alongside users maintained by IUserRepository.
    /// Intended for demo/dev only.
    /// </summary>
    public class InMemoryAuthManager : IAuthManager
    {
        private readonly IUserRepository _userRepo;
        private readonly ConcurrentDictionary<Guid, UserCredentials> _credentials = new();
        private readonly MySafeVault.Services.PasswordHasher _passwordHasher;

        public InMemoryAuthManager(IUserRepository userRepo, MySafeVault.Services.PasswordHasher passwordHasher)
        {
            _userRepo = userRepo;
            _passwordHasher = passwordHasher;
        }

        public async Task<User?> RegisterLocalUserAsync(string username, string email, string password, string? role = null)
        {
            // sanitize inputs
            ValidationHelpers.TryValidateAndSanitize(username, out var cleanUser, out _);
            ValidationHelpers.TryValidateAndSanitize(email, out var cleanEmail, out _);

            var existingUser = (await _userRepo.GetAllAsync())
                .FirstOrDefault(u => string.Equals(u.Username, cleanUser, StringComparison.Ordinal));
            if (existingUser != null) return null;

            var userId = Guid.NewGuid();

            // Validate requested role (only allow Admin or User). Default to User.
            var normalizedRole = (role ?? string.Empty).Trim();
            string[] roles;
            if (string.Equals(normalizedRole, "Admin", StringComparison.OrdinalIgnoreCase))
            {
                roles = new[] { "Admin", "User" };
            }
            else
            {
                // Default to User role. If username is 'admin' assign Admin as well.
                roles = cleanUser.Equals("admin", StringComparison.OrdinalIgnoreCase) ? new[] { "Admin", "User" } : new[] { "User" };
            }

            var user = new User(userId, cleanUser, cleanEmail, roles);

            // Hash the password and store credentials
            var passwordHash = _passwordHasher.HashPassword(user, password ?? string.Empty);
            var credentials = new UserCredentials(userId, passwordHash, roles);

            if (!_credentials.TryAdd(userId, credentials))
            {
                return null;
            }

            return await _userRepo.CreateAsync(user);
        }

        public async Task<User?> ValidateCredentialsAsync(string username, string password)
        {
            ValidationHelpers.TryValidateAndSanitize(username, out var cleanUser, out _);
            if (string.IsNullOrEmpty(cleanUser)) return null;

            var all = await _userRepo.GetAllAsync();
            var user = all.FirstOrDefault(u => string.Equals(u.Username, cleanUser, StringComparison.Ordinal));
            if (user is null) return null;

            var creds = _credentials.GetValueOrDefault(user.UserId);
            if (creds == null) return null;

            return _passwordHasher.VerifyPassword(user, creds.PasswordHash, password ?? string.Empty) ? user : null;
        }

        public Task<UserCredentials?> GetUserCredentialsAsync(Guid userId)
        {
            var creds = _credentials.GetValueOrDefault(userId);
            return Task.FromResult(creds);
        }
    }
}
