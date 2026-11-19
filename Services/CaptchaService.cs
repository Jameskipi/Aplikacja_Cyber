using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aplikacja_Cyber.Services
{
    public interface ICaptchaService
    {
        Task<bool> VerifyTokenAsync(string? token);
    }

    public class GoogleRecaptchaService : ICaptchaService
    {
        private readonly HttpClient _httpClient;
        private readonly string _secretKey;

        public GoogleRecaptchaService(HttpClient httpClient, IConfiguration configuration)
        {
            _httpClient = httpClient;
            _secretKey = configuration["Recaptcha:SecretKey"] ?? string.Empty;
        }

        public async Task<bool> VerifyTokenAsync(string? token)
        {
            if (string.IsNullOrWhiteSpace(token))
                return false;

            var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string, string>("secret", _secretKey),
                new KeyValuePair<string, string>("response", token)
            });

            var response = await _httpClient.PostAsync("https://www.google.com/recaptcha/api/siteverify", content);
            if (!response.IsSuccessStatusCode)
                return false;

            var json = await response.Content.ReadAsStringAsync();
            var result = JsonSerializer.Deserialize<RecaptchaResponse>(json);

            return result?.Success ?? false;
        }

        private class RecaptchaResponse
        {
            [JsonPropertyName("success")]
            public bool Success { get; set; }

            [JsonPropertyName("error-codes")]
            public List<string>? ErrorCodes { get; set; }
        }
    }
}