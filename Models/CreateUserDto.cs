namespace MySafeVault.Models
{
    /// <summary>
    /// DTO for creating or updating a user. Includes optional Role (Admin or User).
    /// </summary>
    public sealed record CreateUserDto(string? Username, string? Email, string? Role);
}
