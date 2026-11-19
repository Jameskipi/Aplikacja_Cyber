using Aplikacja_Cyber.Models;
using Aplikacja_Cyber.Services;

namespace Aplikacja_Cyber.Data
{
    public static class DbInitializer
    {
        public static void Initialize(ApplicationDbContext context, IPasswordService passwordService)
        {
            context.Database.EnsureCreated();

            if (context.Roles.Any()) return;

            // Uprawnienia
            var pView = new Permission { Code = "Read", Description = "Odczyt danych" };
            var pEdit = new Permission { Code = "Write", Description = "Edycja treści" };
            var pAudit = new Permission { Code = "Audit", Description = "Podgląd logów i audyt" };
            var pAdmin = new Permission { Code = "ManageUsers", Description = "Pełna administracja użytkownikami" };

            context.Permissions.AddRange(pView, pEdit, pAudit, pAdmin);
            context.SaveChanges();

            // Role (RBAC)
            var adminRole = new Role { Name = "Administrator" };
            var auditorRole = new Role { Name = "Audytor" };
            var editorRole = new Role { Name = "Redaktor" };
            var readerRole = new Role { Name = "Czytelnik" };

            context.Roles.AddRange(adminRole, auditorRole, editorRole, readerRole);
            context.SaveChanges();

            // Przypisanie uprawnień do ról
            context.RolePermissions.AddRange(
                new RolePermission { RoleId = adminRole.Id, PermissionId = pAdmin.Id },
                new RolePermission { RoleId = adminRole.Id, PermissionId = pView.Id },
                new RolePermission { RoleId = auditorRole.Id, PermissionId = pAudit.Id },
                new RolePermission { RoleId = auditorRole.Id, PermissionId = pView.Id },
                new RolePermission { RoleId = editorRole.Id, PermissionId = pEdit.Id },
                new RolePermission { RoleId = editorRole.Id, PermissionId = pView.Id },
                new RolePermission { RoleId = readerRole.Id, PermissionId = pView.Id }
            );

            // Ustawienia domyślne
            context.Settings.Add(new SecuritySettings
            {
                EnforceCustomPolicy = true,
                PasswordExpirationDays = 90,
                SessionIdleTimeoutMinutes = 15
            });

            // Stworzenie 6 użytkowników testowych
            string defaultHash = passwordService.HashPassword("PierwszeBHP#2026!Bezpieczenstwo");

            var users = new List<User>
            {
                new User { Username = "ADMIN", PasswordHash = defaultHash, RoleId = adminRole.Id, MustChangePassword = false },
                new User { Username = "audytor1", PasswordHash = defaultHash, RoleId = auditorRole.Id, MustChangePassword = false },
                new User { Username = "redaktor1", PasswordHash = defaultHash, RoleId = editorRole.Id, MustChangePassword = false },
                new User { Username = "redaktor2", PasswordHash = defaultHash, RoleId = editorRole.Id, MustChangePassword = false },
                new User { Username = "czytelnik1", PasswordHash = defaultHash, RoleId = readerRole.Id, MustChangePassword = false },
                new User { Username = "nowy_uzytkownik", PasswordHash = defaultHash, RoleId = readerRole.Id, MustChangePassword = true },

                new User
                {
                    Username = "admin_backup",
                    PasswordHash = passwordService.HashPassword(Guid.NewGuid().ToString() + "!Canary#2026"),
                    RoleId = adminRole.Id,
                    MustChangePassword = false,
                    IsCanaryAccount = true
                }
            };

            context.Users.AddRange(users);
            context.SaveChanges();
        }
    }
}
