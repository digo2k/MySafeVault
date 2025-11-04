using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using MySafeVault.Models;

namespace MySafeVault.Services
{
    /// <summary>
    /// Thread-safe in-memory repository for <see cref="User"/> objects.
    /// This is intended for development/demo scenarios only.
    /// </summary>
    public class InMemoryUserRepository : IUserRepository
    {
        private readonly ConcurrentDictionary<Guid, User> _store = new();

        public Task<User> CreateAsync(User user)
        {
            _store[user.UserId] = user;
            return Task.FromResult(user);
        }

        public Task<bool> DeleteAsync(Guid id)
        {
            return Task.FromResult(_store.TryRemove(id, out _));
        }

        public Task<IEnumerable<User>> GetAllAsync()
        {
            var items = _store.Values.ToArray();
            return Task.FromResult<IEnumerable<User>>(items);
        }

        public Task<User?> GetAsync(Guid id)
        {
            _store.TryGetValue(id, out var user);
            return Task.FromResult(user);
        }

        public Task<bool> UpdateAsync(User user)
        {
            if (!_store.ContainsKey(user.UserId)) return Task.FromResult(false);
            _store[user.UserId] = user;
            return Task.FromResult(true);
        }
    }
}
