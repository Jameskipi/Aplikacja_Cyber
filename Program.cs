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

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Account}/{action=Login}/{id?}");

app.Run();