using System.ComponentModel.DataAnnotations;

namespace Aplikacja_Cyber.ViewModels
{
    public class LoginViewModel
    {
        [Required]
        public string Username { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        // Honeypot
        public string? Email { get; set; }
    }

    public class FirstLoginChangePasswordViewModel
    {
        [Required, DataType(DataType.Password)]
        [Display(Name = "Nowe hasło")]
        public string NewPassword { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        [Compare("NewPassword", ErrorMessage = "Hasła nie są identyczne.")]
        [Display(Name = "Powtórz nowe hasło")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public class ChangePasswordViewModel
    {
        [Required, DataType(DataType.Password)]
        [Display(Name = "Stare hasło")]
        public string OldPassword { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        [Display(Name = "Nowe hasło")]
        public string NewPassword { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        [Compare("NewPassword", ErrorMessage = "Hasła nie są identyczne.")]
        [Display(Name = "Powtórz nowe hasło")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public class CreateUserViewModel
    {
        [Required(ErrorMessage = "Login jest wymagany.")]
        [StringLength(50, MinimumLength = 3, ErrorMessage = "Login musi mieć od 3 do 50 znaków.")]
        [Display(Name = "Nazwa użytkownika (login)")]
        public string Username { get; set; } = string.Empty;

        [Required(ErrorMessage = "Wybór roli jest wymagany.")]
        [Display(Name = "Rola")]
        public int RoleId { get; set; }

        [Display(Name = "Generuj hasło jednorazowe OTP (10 znaków, brak 0/O/1/l/I, ważne 8h)")]
        public bool GenerateOtp { get; set; } = true;

        [DataType(DataType.Password)]
        [Display(Name = "Własne hasło początkowe")]
        public string? CustomPassword { get; set; }

        [DataType(DataType.Password)]
        [Compare("CustomPassword", ErrorMessage = "Hasła nie są identyczne.")]
        [Display(Name = "Powtórz hasło")]
        public string? ConfirmCustomPassword { get; set; }

        [Display(Name = "Wymuś zmianę hasła przy pierwszym logowaniu")]
        public bool MustChangePassword { get; set; } = true;
    }
}