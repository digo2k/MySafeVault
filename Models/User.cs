using System;

namespace MySafeVault.Models
{
    /// <summary>
    /// Represents a user with assigned roles.
    /// </summary>
    public sealed record User(Guid UserId, string Username, string Email, string[] Roles);
}
