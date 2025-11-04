using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using MySafeVault.Models;

namespace MySafeVault.Services
{
    public interface IUserRepository
    {
        Task<IEnumerable<User>> GetAllAsync();
        Task<User?> GetAsync(Guid id);
        Task<User> CreateAsync(User user);
        Task<bool> UpdateAsync(User user);
        Task<bool> DeleteAsync(Guid id);
    }
}
