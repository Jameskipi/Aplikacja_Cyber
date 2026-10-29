using System.Security.Cryptography;
using Aplikacja_Cyber.Data;
using Aplikacja_Cyber.Models;
using Microsoft.EntityFrameworkCore;

namespace Aplikacja_Cyber.Services
{
    public interface IPasswordService
    {
        string HashPassword(string password);
        bool VerifyPassword(string password, string hash);
        string GenerateOneTimePassword();
        (bool IsValid, string? ErrorMessage) ValidatePassword(string password, User user, SecuritySettings settings);
    }

    public class PasswordService : IPasswordService
    {
        private readonly ApplicationDbContext _db;

        public PasswordService(ApplicationDbContext db)
        {
            _db = db;
        }

        public string HashPassword(string password)
        {
            return BCrypt.Net.BCrypt.EnhancedHashPassword(password, 12);
        }

        public bool VerifyPassword(string password, string hash)
        {
            return BCrypt.Net.BCrypt.EnhancedVerify(password, hash);
        }

        public string GenerateOneTimePassword()
        {
            const string allowedChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            char[] chars = new char[10];
            byte[] randomBytes = new byte[10];
            RandomNumberGenerator.Fill(randomBytes);

            for (int i = 0; i < 10; i++)
            {
                chars[i] = allowedChars[randomBytes[i] % allowedChars.Length];
            }
            return new string(chars);
        }

        public (bool IsValid, string? ErrorMessage) ValidatePassword(string password, User user, SecuritySettings settings)
        {
            if (settings.EnforceCustomPolicy)
            {
                if (password.Length < 16)
                    return (false, "Hasło musi mieć co najmniej 16 znaków.");

                if (password.Distinct().Count() < 8)
                    return (false, "Hasło musi składać się z co najmniej 8 unikalnych znaków.");
            }

            if (password.ToLower().Contains(user.Username.ToLower()))
            {
                return (false, "Hasło nie może zawierać loginu.");
            }

            var histories = _db.PasswordHistories
                .Where(h => h.UserId == user.Id)
                .OrderByDescending(h => h.CreatedAt)
                .Take(5)
                .ToList();

            if (VerifyPassword(password, user.PasswordHash) || histories.Any(h => VerifyPassword(password, h.PasswordHash)))
            {
                return (false, "Nowe hasło nie może być takie samo jak aktualne ani żadne z poprzednich haseł.");
            }

            return (true, null);
        }
    }
}
