using System.Security.Cryptography;
using System.Text;
using Aplikacja_Cyber.Data;
using Aplikacja_Cyber.Models;
using Microsoft.EntityFrameworkCore;

namespace Aplikacja_Cyber.Services
{
    public class IntegrityReport
    {
        public bool IsIntact { get; set; }
        public int CheckedCount { get; set; }
        public List<string> TamperedDetails { get; set; } = new();
    }

    public interface IAuditService
    {
        Task LogAsync(string username, string action, string description, bool isSuccess);
        Task<IntegrityReport> VerifyIntegrityAsync();
    }

    public class AuditService : IAuditService
    {
        private readonly ApplicationDbContext _db;
        private readonly IHttpContextAccessor _httpContextAccessor;

        public AuditService(ApplicationDbContext db, IHttpContextAccessor httpContextAccessor)
        {
            _db = db;
            _httpContextAccessor = httpContextAccessor;
        }

        public async Task LogAsync(string username, string action, string description, bool isSuccess)
        {
            var httpContext = _httpContextAccessor.HttpContext;
            string ipAddress = httpContext?.Connection.RemoteIpAddress?.ToString() ?? "Nieznane IP";

            if (httpContext != null && httpContext.Request.Headers.TryGetValue("X-Forwarded-For", out var forwardedFor))
            {
                ipAddress = forwardedFor.ToString().Split(',').FirstOrDefault()?.Trim() ?? ipAddress;
            }

            var log = new AuditLog
            {
                Username = string.IsNullOrWhiteSpace(username) ? "Anonim" : username,
                TimestampUtc = DateTime.UtcNow,
                IpAddress = ipAddress,
                Action = action,
                Description = description,
                IsSuccess = isSuccess
            };

            // 1. Zapis wpisu w tabeli głównej, aby uzyskać nadane przez SQLite Id
            _db.AuditLogs.Add(log);
            await _db.SaveChangesAsync();

            // 2. Wyliczenie SHA-512 ze wszystkich pól wpisu i zapis w osobnej tabeli
            string hash = ComputeSha512(log);
            _db.AuditLogHashes.Add(new AuditLogHash
            {
                AuditLogId = log.Id,
                Sha512Hash = hash
            });
            await _db.SaveChangesAsync();
        }

        public async Task<IntegrityReport> VerifyIntegrityAsync()
        {
            var logs = await _db.AuditLogs.AsNoTracking().ToListAsync();
            var storedHashes = await _db.AuditLogHashes.AsNoTracking().ToDictionaryAsync(h => h.AuditLogId, h => h.Sha512Hash);

            var report = new IntegrityReport
            {
                CheckedCount = logs.Count
            };

            // 1. Weryfikacja modyfikacji i nieautoryzowanych dopisków
            foreach (var log in logs)
            {
                if (!storedHashes.TryGetValue(log.Id, out string? expectedHash))
                {
                    report.TamperedDetails.Add($"Wpis ID={log.Id} ({log.TimestampUtc:yyyy-MM-dd HH:mm:ss}, użytkownik: {log.Username}) nie posiada odpowiednika w tabeli hashy (nieautoryzowane dodanie wpisu).");
                    continue;
                }

                string actualHash = ComputeSha512(log);
                if (!CryptographicOperations.FixedTimeEquals(
                        Encoding.UTF8.GetBytes(actualHash),
                        Encoding.UTF8.GetBytes(expectedHash)))
                {
                    report.TamperedDetails.Add($"Wykryto modyfikację wpisu ID={log.Id} ({log.TimestampUtc:yyyy-MM-dd HH:mm:ss}, użytkownik: {log.Username}, akcja: '{log.Action}') – niezgodny skrót SHA-512.");
                }
            }

            // 2. Weryfikacja usunięć (czy w tabeli hashy istnieją ID, których brak w AuditLogs)
            var existingLogIds = logs.Select(l => l.Id).ToHashSet();
            foreach (var hashEntry in storedHashes)
            {
                if (!existingLogIds.Contains(hashEntry.Key))
                {
                    report.TamperedDetails.Add($"Wykryto usunięcie wpisu ID={hashEntry.Key} z dziennika zdarzeń (hash SHA-512 istnieje w tabeli kontrolnej, ale brak rekordu w AuditLogs).");
                }
            }

            report.IsIntact = report.TamperedDetails.Count == 0;
            return report;
        }

        private static string ComputeSha512(AuditLog log)
        {
            // Deterministyczna serializacja wszystkich pól rekordu (Ticks zapewnia pełną precyzję czasu w SQLite)
            string payload = $"{log.Id}|{log.Username}|{log.TimestampUtc.Ticks}|{log.IpAddress}|{log.Action}|{log.Description}|{log.IsSuccess}";
            byte[] bytes = Encoding.UTF8.GetBytes(payload);
            byte[] hashBytes = SHA512.HashData(bytes);
            return Convert.ToHexString(hashBytes);
        }
    }
}