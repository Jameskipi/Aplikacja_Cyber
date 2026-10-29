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

        public AccountController(ApplicationDbContext db, IPasswordService passwordService)
        {
            _db = db;
            _passwordService = passwordService;
        }

        [HttpGet]
        public IActionResult Login()
        {
            if (User.Identity != null && User.Identity.IsAuthenticated)
            {
                return RedirectToAction("Index", "Home");
            }

            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginViewModel model)
        {
            if (!ModelState.IsValid) return View(model);

            var user = await _db.Users
                .Include(u => u.Role)
                .ThenInclude(r => r.RolePermissions)
                .ThenInclude(rp => rp.Permission)
                .SingleOrDefaultAsync(u => u.Username == model.Username);

            bool isValid = user != null && _passwordService.VerifyPassword(model.Password, user.PasswordHash);

            if (!isValid || user!.IsBlocked)
            {
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

            if (user.IsOneTimePasswordActive && user.OneTimePasswordExpiresAt < DateTime.UtcNow)
            {
                ModelState.AddModelError(string.Empty, "Login lub hasło niepoprawne");
                return View(model);
            }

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
            var settings = await _db.Settings.FirstAsync();

            var authProperties = new AuthenticationProperties
            {
                IsPersistent = false,
                ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(settings.SessionIdleTimeoutMinutes)
            };

            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity), authProperties);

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
                ModelState.AddModelError(string.Empty, validation.ErrorMessage!);
                return View(model);
            }

            _db.PasswordHistories.Add(new PasswordHistory { UserId = user!.Id, PasswordHash = user.PasswordHash });

            user.PasswordHash = _passwordService.HashPassword(model.NewPassword);
            user.MustChangePassword = false;
            user.IsOneTimePasswordActive = false;
            user.OneTimePasswordExpiresAt = null;
            user.PasswordCreatedAt = DateTime.UtcNow;

            await _db.SaveChangesAsync();
            return RedirectToAction("Index", "Home");
        }

        [Authorize]
        [HttpGet]
        public IActionResult ChangePassword()
        {
            return View();
        }

        [Authorize]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
        {
            if (!ModelState.IsValid)
                return View(model);

            int userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = await _db.Users.FindAsync(userId);
            var settings = await _db.Settings.FirstAsync();

            // Sprawdzenie starego hasła
            if (!_passwordService.VerifyPassword(model.OldPassword, user!.PasswordHash))
            {
                ModelState.AddModelError(string.Empty, "Podane dotychczasowe hasło jest niepoprawne.");
                return View(model);
            }

            // Weryfikacja nowego hasła 
            var validation = _passwordService.ValidatePassword(model.NewPassword, user, settings);
            if (!validation.IsValid)
            {
                ModelState.AddModelError(string.Empty, validation.ErrorMessage!);
                return View(model);
            }

            // Dodanie starego hasła do historii
            _db.PasswordHistories.Add(new PasswordHistory
            {
                UserId = user.Id,
                PasswordHash = user.PasswordHash,
                CreatedAt = DateTime.UtcNow
            });

            // Nadanie nowego hasła
            user.PasswordHash = _passwordService.HashPassword(model.NewPassword);
            user.PasswordCreatedAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();

            TempData["Success"] = "Hasło zostało pomyślnie zmienione.";
            return RedirectToAction("Index", "Home");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login");
        }

        public IActionResult AccessDenied() => View();
    }
}
