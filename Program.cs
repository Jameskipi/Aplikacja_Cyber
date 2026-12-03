using Aplikacja_Cyber.Data;
using Aplikacja_Cyber.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// Baza danych SQLite
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection") ?? "Data Source=secure_app.db"));

builder.Services.AddScoped<IPasswordService, PasswordService>();

// Rejestracja serwisu Google reCAPTCHA
builder.Services.AddHttpClient<ICaptchaService, GoogleRecaptchaService>();

// Rejestracja serwisu audytu
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<IAuditService, AuditService>();

// Rejestracja serwisu alertów bezpieczeństwa
builder.Services.AddScoped<IAlertService, AlertService>();

// Uwierzytelnianie ciasteczkami z automatycznym wygaszaniem sesji po bezczynności
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.LogoutPath = "/Account/Logout";
        options.AccessDeniedPath = "/Account/AccessDenied";
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;

        // Walidacja bezczynności przy każdym żądaniu HTTP na podstawie ustawień z bazy
        options.Events.OnValidatePrincipal = async context =>
        {
            var db = context.HttpContext.RequestServices.GetRequiredService<ApplicationDbContext>();
            var settings = await db.Settings.FirstOrDefaultAsync();
            var timeoutMinutes = settings?.SessionIdleTimeoutMinutes ?? 15;

            var currentUtc = DateTimeOffset.UtcNow;
            var issuedUtc = context.Properties.IssuedUtc;

            // Jeśli od ostatniej aktywności upłynęło więcej czasu niż dozwolony limit
            if (issuedUtc.HasValue && currentUtc.Subtract(issuedUtc.Value) > TimeSpan.FromMinutes(timeoutMinutes))
            {
                // Unieważnij tożsamość i usuń ciasteczko
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

                // Wymuś natychmiastowe przekierowanie do formularza logowania
                context.Response.Redirect("/Account/Login");
            }
        };
    });

builder.Services.AddControllersWithViews();

var app = builder.Build();

// Inicjalizacja bazy i kont początkowych
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    var pwdService = scope.ServiceProvider.GetRequiredService<IPasswordService>();
    DbInitializer.Initialize(db, pwdService);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

app.Use(async (context, next) =>
{
    context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
    context.Response.Headers["Pragma"] = "no-cache";
    context.Response.Headers["Expires"] = "0";
    await next();
});

app.UseAuthentication();
app.UseAuthorization();

// Fałszywy plik AWS 
app.MapGet("/backup/aws-credentials.json", async (HttpContext context, ApplicationDbContext db) =>
{
    var alert = new Aplikacja_Cyber.Models.CanaryAlert
    {
        TokenType = "Dokument / Klucze AWS",
        TokenIdentifier = "/backup/aws-credentials.json",
        AttackerIp = context.Connection.RemoteIpAddress?.ToString() ?? "Nieznane IP",
        UserAgent = context.Request.Headers["User-Agent"].ToString(),
        Details = "Pobrano lub otwarto fałszywy plik zawierający przynętę kluczy AWS.",
        TriggeredAtUtc = DateTime.UtcNow
    };

    db.CanaryAlerts.Add(alert);
    await db.SaveChangesAsync();

    context.Response.ContentType = "application/json";
    return Results.Ok(new
    {
        aws_access_key_id = "AKIAIOSFODNN7EXAMPLE_TRAP",
        aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY_TRAP",
        region = "eu-central-1"
    });
});

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Account}/{action=Login}/{id?}");

app.Run();