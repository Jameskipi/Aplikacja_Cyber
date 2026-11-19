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
    [Authorize(Roles = "Administrator")]
    public class AdminController : Controller
    {
        private readonly ApplicationDbContext _db;
        private readonly IPasswordService _passwordService;

        public AdminController(ApplicationDbContext db, IPasswordService passwordService)
        {
            _db = db;
            _passwordService = passwordService;
        }

        public async Task<IActionResult> Index()
        {
            var users = await _db.Users.Include(u => u.Role).ToListAsync();
            ViewBag.Settings = await _db.Settings.FirstAsync();
            ViewBag.CanaryAlerts = await _db.CanaryAlerts
                .OrderByDescending(a => a.TriggeredAtUtc)
                .ToListAsync();

            return View(users);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ClearAlerts()
        {
            _db.CanaryAlerts.RemoveRange(_db.CanaryAlerts);
            await _db.SaveChangesAsync();
            return RedirectToAction(nameof(Index));
        }

        [HttpGet]
        public async Task<IActionResult> CreateUser()
        {
            ViewBag.Roles = new SelectList(await _db.Roles.OrderBy(r => r.Name).ToListAsync(), "Id", "Name");
            return View(new CreateUserViewModel());
        }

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

            return RedirectToAction(nameof(Index));
        }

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
            return RedirectToAction(nameof(Index));
        }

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
            return RedirectToAction(nameof(Index));
        }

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
            return RedirectToAction(nameof(Index));
        }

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
            return RedirectToAction(nameof(Index));
        }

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
            return RedirectToAction(nameof(Index));
        }
    }
}
