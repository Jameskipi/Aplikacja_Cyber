using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using Aplikacja_Cyber.Data;
using Aplikacja_Cyber.Models;
using Aplikacja_Cyber.Services;
using Aplikacja_Cyber.ViewModels;

namespace Aplikacja_Cyber.Controllers
{
    [Authorize(Roles = "Administrator,Audytor")]
    public class AdminController : Controller
    {
        private readonly ApplicationDbContext _db;
        private readonly IPasswordService _passwordService;
        private readonly IAuditService _auditService;
        private readonly IAlertService _alertService;

        public AdminController(ApplicationDbContext db, IPasswordService passwordService, IAuditService auditService, IAlertService alertService)
        {
            _db = db;
            _passwordService = passwordService;
            _auditService = auditService;
            _alertService = alertService;
        }

        [Authorize(Roles = "Administrator")]
        public async Task<IActionResult> Index()
        {
            var users = await _db.Users.Include(u => u.Role).ToListAsync();
            ViewBag.Settings = await _db.Settings.FirstAsync();
            ViewBag.CanaryAlerts = await _db.CanaryAlerts
                .OrderByDescending(a => a.TriggeredAtUtc)
                .ToListAsync();

            return View(users);
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ClearAlerts()
        {
            _db.CanaryAlerts.RemoveRange(_db.CanaryAlerts);
            await _db.SaveChangesAsync();
            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpGet]
        public async Task<IActionResult> CreateUser()
        {
            ViewBag.Roles = new SelectList(await _db.Roles.OrderBy(r => r.Name).ToListAsync(), "Id", "Name");
            return View(new CreateUserViewModel());
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> CreateUser(CreateUserViewModel model)
        {
            // Sprawdzenie unikalności nazwy użytkownika
            if (await _db.Users.AnyAsync(u => u.Username.ToLower() == model.Username.Trim().ToLower()))
            {
                ModelState.AddModelError("Username", "Użytkownik o takim loginie już istnieje.");
            }

            string finalPassword;
            bool isOtp = model.GenerateOtp;
            DateTime? otpExpiresAt = null;
            var settings = await _db.Settings.FirstAsync();

            //  Walidacja wybranego wariantu hasła
            if (model.GenerateOtp)
            {
                finalPassword = _passwordService.GenerateOneTimePassword();
                otpExpiresAt = DateTime.UtcNow.AddHours(8); // Ważne dokładnie 8 godzin
            }
            else
            {
                if (string.IsNullOrWhiteSpace(model.CustomPassword))
                {
                    ModelState.AddModelError("CustomPassword", "Podaj hasło lub wybierz generowanie hasła jednorazowego OTP.");
                }
                else
                {
                    // Weryfikacja reguł NIST: min. 16 znaków, min. 8 unikalnych, brak loginu w haśle
                    var tempUser = new User { Id = 0, Username = model.Username, PasswordHash = string.Empty };
                    var validation = _passwordService.ValidatePassword(model.CustomPassword, tempUser, settings);
                    if (!validation.IsValid)
                    {
                        ModelState.AddModelError("CustomPassword", validation.ErrorMessage!);
                    }
                }
                finalPassword = model.CustomPassword ?? string.Empty;
            }

            if (!ModelState.IsValid)
            {
                ViewBag.Roles = new SelectList(await _db.Roles.OrderBy(r => r.Name).ToListAsync(), "Id", "Name", model.RoleId);
                return View(model);
            }

            // Bezpieczny zapis z hashem BCrypt
            var user = new User
            {
                Username = model.Username.Trim(),
                RoleId = model.RoleId,
                PasswordHash = _passwordService.HashPassword(finalPassword),
                MustChangePassword = model.MustChangePassword || isOtp,
                IsOneTimePasswordActive = isOtp,
                OneTimePasswordExpiresAt = otpExpiresAt,
                PasswordCreatedAt = DateTime.UtcNow,
                IsBlocked = false
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            // Przekazanie hasła do jednorazowego wyświetlenia w panelu
            TempData["GeneratedPassword"] = finalPassword;
            TempData["TargetUser"] = user.Username;

            await _auditService.LogAsync(User.Identity!.Name!, "Tworzenie użytkownika", $"Utworzono konto '{user.Username}' z rolą ID={user.RoleId} (OTP: {isOtp}).", true);

            var assignedRole = await _db.Roles.FindAsync(model.RoleId);
            if (assignedRole != null && assignedRole.Name == "Administrator")
            {
                await _alertService.TriggerAdminRoleAssignedAlertAsync(User.Identity!.Name!, user.Username);
            }

            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleBlock(int id)
        {
            var user = await _db.Users.FindAsync(id);
            if (user != null && user.Username != "ADMIN")
            {
                user.IsBlocked = !user.IsBlocked;
                await _db.SaveChangesAsync();
            }

            string stan = user.IsBlocked ? "Zablokowano" : "Odblokowano";
            await _auditService.LogAsync(User.Identity!.Name!, "Blokada konta", $"{stan} konto użytkownika '{user.Username}'.", true);

            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResetPassword(int id)
        {
            var user = await _db.Users.FindAsync(id);
            if (user != null)
            {
                string otp = _passwordService.GenerateOneTimePassword();
                user.PasswordHash = _passwordService.HashPassword(otp);
                user.MustChangePassword = true;
                user.IsOneTimePasswordActive = true;
                user.OneTimePasswordExpiresAt = DateTime.UtcNow.AddHours(8);

                await _db.SaveChangesAsync();

                TempData["GeneratedPassword"] = otp;
                TempData["TargetUser"] = user.Username;
            }

            await _auditService.LogAsync(User.Identity!.Name!, "Reset hasła", $"Wygenerowano nowe hasło jednorazowe (OTP) dla użytkownika '{user.Username}'.", true);

            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Delete(int id)
        {
            var user = await _db.Users.FindAsync(id);
            if (user != null && user.Username != "ADMIN")
            {
                _db.Users.Remove(user);
                await _db.SaveChangesAsync();
            }

            await _auditService.LogAsync(User.Identity!.Name!, "Usunięcie użytkownika", $"Trwale usunięto konto użytkownika '{user.Username}'.", true);

            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UpdateSettings(SecuritySettings newSettings)
        {
            var settings = await _db.Settings.FirstAsync();
            settings.EnforceCustomPolicy = newSettings.EnforceCustomPolicy;
            settings.PasswordExpirationDays = newSettings.PasswordExpirationDays;
            settings.SessionIdleTimeoutMinutes = newSettings.SessionIdleTimeoutMinutes;
            settings.MaxFailedLoginAttempts = newSettings.MaxFailedLoginAttempts < 1 ? 1 : newSettings.MaxFailedLoginAttempts;

            await _db.SaveChangesAsync();
            TempData["Success"] = "Ustawienia bezpieczeństwa zaktualizowane.";
            await _auditService.LogAsync(User.Identity!.Name!, "Zmiana ustawień",
                $"Zaktualizowano politykę: Enforce={settings.EnforceCustomPolicy}, Ważność={settings.PasswordExpirationDays}d, Sesja={settings.SessionIdleTimeoutMinutes}m, MaxPrób={settings.MaxFailedLoginAttempts}.", true);
            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UnlockAccount(int id)
        {
            var user = await _db.Users.FindAsync(id);
            if (user != null)
            {
                user.FailedLoginAttempts = 0;
                user.LockoutEndUtc = null;
                await _db.SaveChangesAsync();
                TempData["Success"] = $"Blokada czasowa dla użytkownika {user.Username} została zdjęta.";
            }

            await _auditService.LogAsync(User.Identity!.Name!, "Odblokowanie konta", $"Administrator zdjął blokadę czasową dla '{user.Username}'.", true);

            return RedirectToAction(nameof(Index));
        }

        [Authorize(Roles = "Administrator,Audytor")]
        [HttpGet]
        public async Task<IActionResult> AuditLogs(string? searchUser, DateTime? dateFrom, DateTime? dateTo, string? actionType)
        {
            var query = BuildFilteredAuditQuery(searchUser, dateFrom, dateTo, actionType);

            // Pobranie unikalnych typów akcji do listy rozwijanej w filtrze
            ViewBag.ActionTypes = await _db.AuditLogs
                .Select(l => l.Action)
                .Distinct()
                .OrderBy(a => a)
                .ToListAsync();

            // Zachowanie wybranych wartości filtrów w widoku
            ViewBag.SearchUser = searchUser;
            ViewBag.DateFrom = dateFrom?.ToString("yyyy-MM-dd");
            ViewBag.DateTo = dateTo?.ToString("yyyy-MM-dd");
            ViewBag.ActionType = actionType;

            var logs = await query
                .OrderByDescending(l => l.TimestampUtc)
                .Take(500)
                .ToListAsync();

            return View(logs);
        }

        [Authorize(Roles = "Administrator,Audytor")]
        [HttpGet]
        public async Task<IActionResult> ExportAuditLogs(string? searchUser, DateTime? dateFrom, DateTime? dateTo, string? actionType)
        {
            var query = BuildFilteredAuditQuery(searchUser, dateFrom, dateTo, actionType);
            var logs = await query
                .OrderByDescending(l => l.TimestampUtc)
                .ToListAsync();

            // Rejestracja faktu wyeksportowania dziennika w logach
            await _auditService.LogAsync(
                User.Identity!.Name!,
                "Eksport logów",
                $"Wyeksportowano {logs.Count} rekordów dziennika zdarzeń do pliku CSV.",
                true);

            var sb = new System.Text.StringBuilder();
            sb.AppendLine("ID;Data i czas (UTC);Uzytkownik;Adres IP;Typ zdarzenia;Opis;Wynik");

            foreach (var log in logs)
            {
                string resultText = log.IsSuccess ? "Sukces" : "Blad";
                string safeDesc = log.Description.Replace(";", ",").Replace("\r", " ").Replace("\n", " ");
                sb.AppendLine($"{log.Id};{log.TimestampUtc:yyyy-MM-dd HH:mm:ss};{log.Username};{log.IpAddress};{log.Action};{safeDesc};{resultText}");
            }

            var preamble = System.Text.Encoding.UTF8.GetPreamble();
            var contentBytes = System.Text.Encoding.UTF8.GetBytes(sb.ToString());
            var fileBytes = preamble.Concat(contentBytes).ToArray();

            string fileName = $"audit_logs_{DateTime.UtcNow:yyyyMMdd_HHmmss}.csv";
            return File(fileBytes, "text/csv; charset=utf-8", fileName);
        }

        private IQueryable<AuditLog> BuildFilteredAuditQuery(string? searchUser, DateTime? dateFrom, DateTime? dateTo, string? actionType)
        {
            var query = _db.AuditLogs.AsQueryable();

            if (!string.IsNullOrWhiteSpace(searchUser))
            {
                string normalizedUser = searchUser.Trim().ToLower();
                query = query.Where(l => l.Username.ToLower().Contains(normalizedUser));
            }

            if (dateFrom.HasValue)
            {
                var startUtc = DateTime.SpecifyKind(dateFrom.Value.Date, DateTimeKind.Utc);
                query = query.Where(l => l.TimestampUtc >= startUtc);
            }

            if (dateTo.HasValue)
            {
                var endUtc = DateTime.SpecifyKind(dateTo.Value.Date.AddDays(1), DateTimeKind.Utc);
                query = query.Where(l => l.TimestampUtc < endUtc);
            }

            if (!string.IsNullOrWhiteSpace(actionType))
            {
                query = query.Where(l => l.Action == actionType);
            }

            return query;
        }

        [Authorize(Roles = "Administrator")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> VerifyLogsIntegrity()
        {
            var report = await _auditService.VerifyIntegrityAsync();

            // Zapis samego faktu przeprowadzenia weryfikacji do dziennika
            await _auditService.LogAsync(
                User.Identity!.Name!,
                "Weryfikacja integralności",
                report.IsIntact
                    ? $"Sprawdzono {report.CheckedCount} wpisów – dziennik nienaruszony."
                    : $"Wykryto naruszenie integralności dziennika ({report.TamperedDetails.Count} niezgodności).",
                report.IsIntact);

            TempData["IntegrityIsIntact"] = report.IsIntact;
            TempData["IntegrityCheckedCount"] = report.CheckedCount;
            TempData["IntegrityDetails"] = System.Text.Json.JsonSerializer.Serialize(report.TamperedDetails);

            return RedirectToAction(nameof(AuditLogs));
        }
    }
}
