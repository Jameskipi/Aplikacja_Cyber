using System.Net;
using System.Net.Mail;
using Aplikacja_Cyber.Data;
using Microsoft.EntityFrameworkCore;

namespace Aplikacja_Cyber.Services
{
    public interface IAlertService
    {
        Task CheckBruteForceRuleAsync(string targetUsername);
        Task TriggerAdminRoleAssignedAlertAsync(string actorUsername, string targetUsername);
    }

    public class AlertService : IAlertService
    {
        private readonly ApplicationDbContext _db;
        private readonly IAuditService _auditService;
        private readonly IConfiguration _config;
        private readonly IWebHostEnvironment _env;

        public AlertService(
            ApplicationDbContext db,
            IAuditService auditService,
            IConfiguration config,
            IWebHostEnvironment env)
        {
            _db = db;
            _auditService = auditService;
            _config = config;
            _env = env;
        }

        // Co najmniej 5 nieudanych logowań na jedno konto w ciągu 5 minut
        public async Task CheckBruteForceRuleAsync(string targetUsername)
        {
            if (string.IsNullOrWhiteSpace(targetUsername)) return;

            var fiveMinutesAgo = DateTime.UtcNow.AddMinutes(-5);

            int recentFailures = await _db.AuditLogs
                .Where(l => !l.IsSuccess &&
                            l.Username == targetUsername &&
                            l.Action.Contains("logowanie") &&
                            l.TimestampUtc >= fiveMinutesAgo)
                .CountAsync();

            // Alert dokładnie przy 5. próbie
            if (recentFailures >= 5 && recentFailures % 5 == 0)
            {
                string title = $"[ALERT] Wykryto atak Brute-Force na konto '{targetUsername}'";
                string details = $"Reguła detekcji #1: Wykryto {recentFailures} nieudanych prób logowania na konto '{targetUsername}' w ciągu ostatnich 5 minut.";

                await _auditService.LogAsync(targetUsername, "ALERT BEZPIECZEŃSTWA", details, false);
                await SendEmailAlertAsync(title, details);
            }
        }

        // Nadanie komuś roli Administratora
        public async Task TriggerAdminRoleAssignedAlertAsync(string actorUsername, string targetUsername)
        {
            string title = $"[ALERT] Nadano uprawnienia Administratora użytkownikowi '{targetUsername}'";
            string details = $"Reguła detekcji #2 (Eskalacja uprawnień): Użytkownik '{actorUsername}' nadał rolę 'Administrator' dla konta '{targetUsername}'.";

            await _auditService.LogAsync(actorUsername, "ALERT BEZPIECZEŃSTWA", details, true);
            await SendEmailAlertAsync(title, details);
        }

        private async Task SendEmailAlertAsync(string subject, string body)
        {
            string toEmail = _config["EmailAlerts:AdminEmail"] ?? "admin@localhost";
            string fromEmail = _config["EmailAlerts:SenderEmail"] ?? "system@localhost";
            bool useLocalFolder = bool.TryParse(_config["EmailAlerts:UseLocalPickupDirectory"], out var local) && local;

            using var message = new MailMessage(fromEmail, toEmail)
            {
                Subject = subject,
                Body = $"Czas zdarzenia (UTC): {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}\n" +
                       $"Źródło: System Monitorowania Bezpieczeństwa (ASP.NET Core MVC)\n\n" +
                       $"Szczegóły alertu:\n{body}\n",
                IsBodyHtml = false
            };

            using var client = new SmtpClient();

            if (useLocalFolder)
            {
                string folderName = _config["EmailAlerts:PickupDirectoryPath"] ?? "SentAlerts";
                string fullPath = Path.Combine(_env.ContentRootPath, folderName);
                Directory.CreateDirectory(fullPath);

                client.DeliveryMethod = SmtpDeliveryMethod.SpecifiedPickupDirectory;
                client.PickupDirectoryLocation = fullPath;
            }
            else
            {
                client.Host = _config["EmailAlerts:SmtpHost"] ?? "localhost";
                client.Port = int.TryParse(_config["EmailAlerts:SmtpPort"], out var port) ? port : 587;
                client.EnableSsl = true;
                client.Credentials = new NetworkCredential(
                    _config["EmailAlerts:SmtpUser"],
                    _config["EmailAlerts:SmtpPass"]);
            }

            await client.SendMailAsync(message);
        }
    }
}