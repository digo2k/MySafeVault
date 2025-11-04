using System;
using System.Data;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Data.SqlClient;
using MySafeVault.Utils;
using MySafeVault.Models;

namespace MySafeVault.Services
{
    /// <summary>
    /// Demonstrates secure handling of user-provided data and parameterized SQL statements.
    /// This service expects a database table named [Users] with columns:
    /// UserId uniqueidentifier PRIMARY KEY, Username nvarchar(200), Email nvarchar(200), PasswordHash nvarchar(max)
    /// </summary>
    public class AuthService
    {
        private readonly string _connectionString;

        public AuthService(IConfiguration configuration)
        {
            _connectionString = configuration.GetConnectionString("DefaultConnection")
                ?? throw new InvalidOperationException("DefaultConnection string is not configured.");
        }

        /// <summary>
        /// Registers a new user using parameterized SQL and a secure password hash.
        /// Returns created user's Guid on success.
        /// </summary>
        public async Task<Guid?> RegisterAsync(string username, string email, string password)
        {
            // Sanitize and validate inputs using whitelist sanitizer
            if (!ValidationHelpers.TryValidateAndSanitize(username, out var cleanUser, out var reasonUser) ||
                string.IsNullOrEmpty(cleanUser))
            {
                return null;
            }

            if (!ValidationHelpers.TryValidateAndSanitize(email, out var cleanEmail, out var reasonEmail) ||
                string.IsNullOrEmpty(cleanEmail))
            {
                return null;
            }

            // Hash password (never store plain text)
            var passwordHash = MySafeVault.Utils.PasswordHasher.HashPassword(password ?? string.Empty);

            var id = Guid.NewGuid();

            const string sql = @"INSERT INTO Users (UserId, Username, Email, PasswordHash)
                                 VALUES (@id, @username, @email, @passwordHash);";

            await using var conn = new SqlConnection(_connectionString);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand(sql, conn);
            cmd.Parameters.Add(new SqlParameter("@id", SqlDbType.UniqueIdentifier) { Value = id });
            cmd.Parameters.Add(new SqlParameter("@username", SqlDbType.NVarChar, 200) { Value = cleanUser });
            cmd.Parameters.Add(new SqlParameter("@email", SqlDbType.NVarChar, 200) { Value = cleanEmail });
            cmd.Parameters.Add(new SqlParameter("@passwordHash", SqlDbType.NVarChar) { Value = passwordHash });

            var rows = await cmd.ExecuteNonQueryAsync();
            return rows == 1 ? id : null;
        }

        /// <summary>
        /// Authenticates a user by username and password using parameterized queries and secure hash verification.
        /// </summary>
        public async Task<User?> AuthenticateAsync(string username, string password)
        {
            if (!ValidationHelpers.TryValidateAndSanitize(username, out var cleanUser, out _))
            {
                return null;
            }

            const string sql = @"SELECT UserId, Username, Email, PasswordHash FROM Users WHERE Username = @username;";

            await using var conn = new SqlConnection(_connectionString);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand(sql, conn);
            cmd.Parameters.Add(new SqlParameter("@username", SqlDbType.NVarChar, 200) { Value = cleanUser });

            await using var reader = await cmd.ExecuteReaderAsync(CommandBehavior.SingleRow);
            if (!await reader.ReadAsync()) return null;

            var userId = reader.GetGuid(0);
            var dbUsername = reader.GetString(1);
            var email = reader.GetString(2);
            var passwordHash = reader.GetString(3);

            // Verify password using constant-time comparison
            if (!MySafeVault.Utils.PasswordHasher.VerifyPassword(passwordHash, password ?? string.Empty))
            {
                return null;
            }

            // Roles not stored in this example DB; default to User role
            return new User(userId, dbUsername, email, new[] { "User" });
        }

        /// <summary>
        /// Example of a parameterized search query. Uses LIKE with parameters and escapes wildcard characters.
        /// </summary>
        public async Task<System.Collections.Generic.List<User>> SearchUsersAsync(string rawSearch)
        {
            var results = new System.Collections.Generic.List<User>();

            // Sanitize search term by removing disallowed chars and then escape SQL LIKE wildcards
            ValidationHelpers.TryValidateAndSanitize(rawSearch, out var clean, out _);
            if (string.IsNullOrEmpty(clean)) return results;

            // Escape % and _ by replacing with escaped versions and use ESCAPE '\' clause
            var escaped = clean.Replace("%", "\\%").Replace("_", "\\_");
            var likePattern = $"%{escaped}%";

            const string sql = @"SELECT UserId, Username, Email FROM Users WHERE Username LIKE @p ESCAPE '\\' OR Email LIKE @p ESCAPE '\\'";

            await using var conn = new SqlConnection(_connectionString);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand(sql, conn);
            cmd.Parameters.Add(new SqlParameter("@p", SqlDbType.NVarChar, 400) { Value = likePattern });

            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                results.Add(new User(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), new[] { "User" }));
            }

            return results;
        }
    }
}
