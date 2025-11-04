using System.Text;
using System.Text.RegularExpressions;

namespace MySafeVault.Utils
{
    /// <summary>
    /// Helpers for validating and sanitizing user input.
    /// Uses a whitelist approach: only Unicode letters, digits and the characters '@', '#', '$' are allowed.
    /// All other characters are removed by the sanitizer.
    /// </summary>
    public static class ValidationHelpers
    {
        // Regex using Unicode categories: \p{L} = any kind of letter, \p{N} = any kind of numeric character.
        private static readonly Regex AllowedPattern = new(@"^[\p{L}\p{N}@#$]+$", RegexOptions.Compiled);

        /// <summary>
        /// Returns true when <paramref name="input"/> contains only allowed characters (letters, digits, @, #, $).
        /// Null or empty input returns false.
        /// </summary>
        public static bool IsValidUserInput(string? input)
        {
            if (string.IsNullOrEmpty(input)) return false;
            return AllowedPattern.IsMatch(input);
        }

        /// <summary>
        /// Produces a sanitized version of the input by removing any characters that are not letters, digits, @, # or $.
        /// The result is normalized (Form C), control characters removed, trimmed and truncated to <paramref name="maxLength"/>.
        /// This method does NOT HTML-encode or escape the value for output contexts; perform context-specific encoding when rendering.
        /// </summary>
        /// <param name="input">Input string to sanitize. May be null.</param>
        /// <param name="maxLength">Maximum allowed length for the sanitized output.</param>
        /// <returns>Sanitized string (empty string if input is null or no allowed characters remain).</returns>
        public static string SanitizeUserInput(string? input, int maxLength = 256)
        {
            if (string.IsNullOrEmpty(input)) return string.Empty;

            // Normalize to composed form to reduce variation in unicode representations
            var normalized = input.Normalize(NormalizationForm.FormC);

            var sb = new StringBuilder(capacity: Math.Min(normalized.Length, maxLength));

            foreach (var ch in normalized)
            {
                // Skip control characters
                if (char.IsControl(ch)) continue;

                // Whitelist: letters and digits (Unicode), and @ # $
                if (char.IsLetter(ch) || char.IsDigit(ch) || ch == '@' || ch == '#' || ch == '$')
                {
                    sb.Append(ch);
                    if (sb.Length >= maxLength) break;
                }
                // All other characters are ignored (removed)
            }

            return sb.ToString();
        }

        /// <summary>
        /// Attempts to sanitize and validate input. Returns true when the sanitized value is non-empty and contains only allowed characters.
        /// The out parameters provide the sanitized result and an optional reason describing modifications or failure.
        /// </summary>
        public static bool TryValidateAndSanitize(string? input, out string sanitized, out string? reason, int maxLength = 256)
        {
            sanitized = SanitizeUserInput(input, maxLength);

            if (string.IsNullOrEmpty(sanitized))
            {
                reason = "Input is empty or contained no allowed characters after sanitization.";
                return false;
            }

            // If the sanitized value differs from the original (normalized) input, report that characters were removed.
            var normalized = (input ?? string.Empty).Normalize(NormalizationForm.FormC);
            if (!string.Equals(sanitized, normalized, StringComparison.Ordinal))
            {
                reason = "Input contained disallowed characters which were removed by the sanitizer.";
                return true;
            }

            reason = null;
            return true;
        }
    }
}

