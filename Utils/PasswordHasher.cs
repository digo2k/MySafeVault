using System;
using System.Security.Cryptography;

namespace MySafeVault.Utils
{
    /// <summary>
    /// Simple PBKDF2-based password hasher.
    /// Produces a string in the format: {iterations}.{salt-base64}.{hash-base64}
    /// </summary>
    public static class PasswordHasher
    {
        public static string HashPassword(string password, int iterations = 100_000)
        {
            if (password is null) throw new ArgumentNullException(nameof(password));

            var salt = new byte[16];
            RandomNumberGenerator.Fill(salt);

            using var derive = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
            var subkey = derive.GetBytes(32);

            return string.Concat(iterations, '.', Convert.ToBase64String(salt), '.', Convert.ToBase64String(subkey));
        }

        public static bool VerifyPassword(string hashed, string password)
        {
            if (hashed is null) throw new ArgumentNullException(nameof(hashed));
            if (password is null) throw new ArgumentNullException(nameof(password));

            var parts = hashed.Split('.');
            if (parts.Length != 3) return false;

            if (!int.TryParse(parts[0], out var iterations)) return false;

            var salt = Convert.FromBase64String(parts[1]);
            var storedSubkey = Convert.FromBase64String(parts[2]);

            using var derive = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
            var generated = derive.GetBytes(storedSubkey.Length);

            return CryptographicOperations.FixedTimeEquals(generated, storedSubkey);
        }
    }
}
