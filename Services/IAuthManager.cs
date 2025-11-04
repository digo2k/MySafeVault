using System;
using System.Threading.Tasks;
using MySafeVault.Models;

namespace MySafeVault.Services
{
    public interface IAuthManager
    {
        Task<User?> ValidateCredentialsAsync(string username, string password);
        /// <summary>
        /// Registers a local user and assigns the requested role ("Admin" or "User").
        /// If role is null or invalid, defaults to "User".
        /// Returns created User or null on failure.
        /// </summary>
        Task<User?> RegisterLocalUserAsync(string username, string email, string password, string? role = null);
        Task<UserCredentials?> GetUserCredentialsAsync(Guid userId);
    }
}
