using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Aplikacja_Cyber.Data;
using Aplikacja_Cyber.Models;
using Aplikacja_Cyber.Services;
using Aplikacja_Cyber.ViewModels;

namespace Aplikacja_Cyber.Controllers
{
    public class AccountController : Controller
    {
        private readonly ApplicationDbContext _db;
        private readonly IPasswordService _passwordService;
        private readonly ICaptchaService _captchaService;
        private readonly IConfiguration _configuration;
        private readonly IAuditService _auditService;
        private readonly IAlertService _alertService;

        public AccountController(
            ApplicationDbContext db,
            IPasswordService passwordService,
            ICaptchaService captchaService,
            IConfiguration configuration,
            IAuditService auditService,
            IAlertService alertService)
        {
            _db = db;
            _passwordService = passwordService;
            _captchaService = captchaService;
            _configuration = configuration;
            _auditService = auditService;
            _alertService = alertService;
        }

        [HttpGet]
        public IActionResult Login()
        {
            if (User.Identity != null && User.Identity.IsAuthenticated)
            {
                return RedirectToAction("Index", "Home");
            }

            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginViewModel model)
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];

            if (!ModelState.IsValid) return View(model);

            string? captchaToken = Request.Form["g-recaptcha-response"];
            bool isCaptchaValid = await _captchaService.VerifyTokenAsync(captchaToken);

            if (!isCaptchaValid)
            {
                await _auditService.LogAsync(model.Username, "Logowanie (CAPTCHA)", "Nieudana weryfikacja wyzwania reCAPTCHA.", false);
                ModelState.AddModelError(string.Empty, "Potwierdź, że nie jesteś robotem (wyzwanie CAPTCHA wygasło lub jest niepoprawne).");
                return View(model);
            }
            if (!ModelState.IsValid) return View(model);

            // Sprawdzenie Honeypot
            if (!string.IsNullOrEmpty(model.Email))
            {
                await _auditService.LogAsync(model.Username, "Logowanie (Honeypot)", "Wypełniono ukryte pole pułapki Email – wykryto bota.", false);
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            var settings = await _db.Settings.FirstAsync();
            var user = await _db.Users
                .Include(u => u.Role)
                .ThenInclude(r => r.RolePermissions)
                .ThenInclude(rp => rp.Permission)
                .SingleOrDefaultAsync(u => u.Username == model.Username);

            // Sprawdzenie, czy konto jest kontem-pułapką (Honey Account) i zapisanie alertu w bazie danych
            if (user != null && user.IsCanaryAccount)
            {
                await _auditService.LogAsync(user.Username, "Konto-pułapka (Canarytoken)", "Próba logowania na konto-pułapkę.", false);

                var alert = new CanaryAlert
                {
                    TokenType = "Konto-pułapka (Honey Account)",
                    TokenIdentifier = user.Username,
                    AttackerIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Nieznane IP",
                    UserAgent = Request.Headers["User-Agent"].ToString(),
                    Details = $"Próba logowania na konto-pułapkę przy użyciu hasła: '{model.Password}'",
                    TriggeredAtUtc = DateTime.UtcNow
                };

                _db.CanaryAlerts.Add(alert);
                await _db.SaveChangesAsync();

                // Zwracamy standardowy komunikat
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            // Sprawdzenie czy konto istnieje i czy jest zablokowane na stałe przez admina
            if (user == null || user.IsBlocked)
            {
                string reason = user == null ? "Nieistniejący login." : "Konto zablokowane przez administratora.";
                await _auditService.LogAsync(model.Username, "Nieudane logowanie", reason, false);
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            // Sprawdzenie aktywnej blokady czasowej (15 minut)
            if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value > DateTime.UtcNow)
            {
                await _auditService.LogAsync(user.Username, "Nieudane logowanie", "Próba logowania w trakcie aktywnej blokady czasowej.", false);

                var remaining = user.LockoutEndUtc.Value - DateTime.UtcNow;
                int minutes = (int)Math.Ceiling(remaining.TotalMinutes);
                int seconds = remaining.Seconds;

                ViewBag.LockoutRemainingSeconds = (int)Math.Ceiling(remaining.TotalSeconds);
                ModelState.AddModelError(string.Empty,
                    $"Konto zostało tymczasowo zablokowane z powodu zbyt wielu błędnych prób. Spróbuj ponownie za: {remaining.Minutes} min {seconds} sek.");
                return View(model);
            }

            // Jeśli blokada czasowa właśnie wygasła – wyzeruj licznik przed weryfikacją hasła
            if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value <= DateTime.UtcNow)
            {
                user.LockoutEndUtc = null;
                user.FailedLoginAttempts = 0;
            }

            // Weryfikacja hasła
            bool isPasswordValid = _passwordService.VerifyPassword(model.Password, user.PasswordHash);

            if (!isPasswordValid)
            {
                user.FailedLoginAttempts++;

                if (user.FailedLoginAttempts >= settings.MaxFailedLoginAttempts)
                {
                    user.LockoutEndUtc = DateTime.UtcNow.AddMinutes(15);
                    await _db.SaveChangesAsync();

                    await _auditService.LogAsync(user.Username, "Blokada konta", $"Przekroczono limit ({settings.MaxFailedLoginAttempts}) błędnych prób. Konto zablokowane na 15 min.", false);

                    ViewBag.LockoutRemainingSeconds = 15 * 60;
                    ModelState.AddModelError(string.Empty,
                        "Przekroczono limit błędnych logowań. Konto zostało zablokowane na 15 minut (15 min 0 sek).");
                    return View(model);
                }

                await _db.SaveChangesAsync();
                await _auditService.LogAsync(user.Username, "Nieudane logowanie", $"Podano niepoprawne hasło (próba {user.FailedLoginAttempts}/{settings.MaxFailedLoginAttempts}).", false);
                await _alertService.CheckBruteForceRuleAsync(user.Username);
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            // Sprawdzenie wygaśnięcia hasła jednorazowego (OTP)
            if (user.IsOneTimePasswordActive && user.OneTimePasswordExpiresAt < DateTime.UtcNow)
            {
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            // Sukces logowania – reset licznika błędnych prób i blokady
            user.FailedLoginAttempts = 0;
            user.LockoutEndUtc = null;
            await _db.SaveChangesAsync();

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.Role, user.Role.Name)
            };

            foreach (var rp in user.Role.RolePermissions)
            {
                claims.Add(new Claim("Permission", rp.Permission.Code));
            }

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            var authProperties = new AuthenticationProperties
            {
                IsPersistent = true,
                AllowRefresh = true
            };

            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity), authProperties);

            await _auditService.LogAsync(user.Username, "Logowanie", "Pomyślne zalogowanie do systemu.", true);

            if (user.MustChangePassword)
            {
                return RedirectToAction("FirstLoginChangePassword");
            }

            return RedirectToAction("Index", "Home");
        }

        [Authorize]
        [HttpGet]
        public IActionResult FirstLoginChangePassword() => View();

        [Authorize]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> FirstLoginChangePassword(FirstLoginChangePasswordViewModel model)
        {
            if (!ModelState.IsValid) return View(model);

            int userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = await _db.Users.FindAsync(userId);
            var settings = await _db.Settings.FirstAsync();

            var validation = _passwordService.ValidatePassword(model.NewPassword, user!, settings);
            if (!validation.IsValid)
            {
                await _auditService.LogAsync(user.Username, "Pierwsza zmiana hasła", $"Odrzucono nowe hasło: {validation.ErrorMessage}", false);
                ModelState.AddModelError(string.Empty, validation.ErrorMessage!);
                return View(model);
            }

            _db.PasswordHistories.Add(new PasswordHistory { UserId = user!.Id, PasswordHash = user.PasswordHash });

            user.PasswordHash = _passwordService.HashPassword(model.NewPassword);
            user.MustChangePassword = false;
            user.IsOneTimePasswordActive = false;
            user.OneTimePasswordExpiresAt = null;
            user.PasswordCreatedAt = DateTime.UtcNow;

            await _auditService.LogAsync(user.Username, "Pierwsza zmiana hasła", "Pomyślnie zmieniono hasło użytkownika.", true);

            await _db.SaveChangesAsync();
            return RedirectToAction("Index", "Home");
        }

        [Authorize]
        [HttpGet]
        public IActionResult ChangePassword()
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];
            return View();
        }

        [Authorize]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];

            if (!ModelState.IsValid)
                return View(model);

            // Weryfikacja wyzwania reCAPTCHA v2 (jednorazowy token ważny 2 minuty)
            string? captchaToken = Request.Form["g-recaptcha-response"];
            bool isCaptchaValid = await _captchaService.VerifyTokenAsync(captchaToken);

            int userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = await _db.Users.FindAsync(userId);
            var settings = await _db.Settings.FirstAsync();

            if (!isCaptchaValid)
            {
                await _auditService.LogAsync(user.Username, "Zmiana hasła", "Nieudany test Captcha.", false);
                ModelState.AddModelError(string.Empty, "Potwierdź, że nie jesteś robotem (wyzwanie CAPTCHA wygasło lub jest niepoprawne).");
                return View(model);
            }

            // Sprawdzenie dotychczasowego hasła
            if (!_passwordService.VerifyPassword(model.OldPassword, user!.PasswordHash))
            {
                await _auditService.LogAsync(user.Username, "Zmiana hasła", "Nieudana próba zmiany hasła – podano błędne stare hasło.", false);
                ModelState.AddModelError(string.Empty, "Podane dotychczasowe hasło jest niepoprawne.");
                return View(model);
            }

            // Walidacja nowego hasła (polityka NIST, historia haseł)
            var validation = _passwordService.ValidatePassword(model.NewPassword, user, settings);
            if (!validation.IsValid)
            {
                await _auditService.LogAsync(user.Username, "Zmiana hasła", $"Odrzucono nowe hasło: {validation.ErrorMessage}", false);
                ModelState.AddModelError(string.Empty, validation.ErrorMessage!);
                return View(model);
            }

            // Zapis starego hasła do historii
            _db.PasswordHistories.Add(new PasswordHistory
            {
                UserId = user.Id,
                PasswordHash = user.PasswordHash,
                CreatedAt = DateTime.UtcNow
            });

            // Zapis nowego hasła
            user.PasswordHash = _passwordService.HashPassword(model.NewPassword);
            user.PasswordCreatedAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();

            await _auditService.LogAsync(user.Username, "Zmiana hasła", "Pomyślnie zmieniono hasło użytkownika.", true);

            TempData["Success"] = "Hasło zostało pomyślnie zmienione.";
            return RedirectToAction("Index", "Home");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Logout()
        {
            string username = User.Identity?.Name ?? "Nieznany";
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            await _auditService.LogAsync(username, "Wylogowanie", "Ręczne wylogowanie użytkownika z sesji.", true);
            return RedirectToAction("Login");
        }

        public async Task<IActionResult> AccessDenied()
        {
            string username = User.Identity?.Name ?? "Anonim";
            await _auditService.LogAsync(username, "Odmowa dostępu", "Próba uzyskania dostępu do zasobu bez wymaganych uprawnień (403).", false);
            return View();
        }
    }
}
