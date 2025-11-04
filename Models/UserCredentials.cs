namespace MySafeVault.Models;

public class UserCredentials
{
    public UserCredentials(Guid userId, string passwordHash, string[] roles)
    {
        UserId = userId;
        PasswordHash = passwordHash;
        Roles = roles;
    }

    public Guid UserId { get; }
    public string PasswordHash { get; }
    public string[] Roles { get; }
}