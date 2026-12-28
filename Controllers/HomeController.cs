using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

public class HomeController : Controller
{
    private readonly IUrlShortenerService _urlShortenerService;
    private readonly IAnalyticsService _analyticsService;
    private readonly IApiKeyService _apiKeyService;
    private readonly IUserService _userService;
    private readonly IConfiguration _configuration;

    public HomeController(
        IUrlShortenerService urlShortenerService,
        IAnalyticsService analyticsService,
        IApiKeyService apiKeyService,
        IUserService userService,
        IConfiguration configuration)
    {
        _urlShortenerService = urlShortenerService;
        _analyticsService = analyticsService;
        _apiKeyService = apiKeyService;
        _userService = userService;
        _configuration = configuration;
    }

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        ViewBag.BaseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        if (User.Identity?.IsAuthenticated == true)
        {
            var userId = GetCurrentUserId();
            if (userId.HasValue)
            {
                var user = await _userService.GetUserByIdAsync(userId.Value);
                ViewBag.IsAdmin = user?.IsAdmin ?? false;
            }
        }

        return View();
    }

    [HttpPost]
    [EnableRateLimiting("shorten")]
    public async Task<IActionResult> CreateShortLink(
        string originalUrl,
        string? customCode = null,
        string? title = null,
        string? expiresIn = null,
        string? linkPassword = null)
    {
        var userId = User.Identity?.IsAuthenticated == true ? GetCurrentUserId() : null;

        DateTime? expiresAtUtc = ParseExpiryPreset(expiresIn);
        if (!string.IsNullOrWhiteSpace(expiresIn) && expiresIn != "never" && !expiresAtUtc.HasValue)
        {
            return BadRequest(new { success = false, message = "Invalid expiration option." });
        }

        // Only authenticated users can set titles or password locks cleanly? Allowing password lock for logged-in or all is fine;
        // keeping password lock & analytics nicely tied to logged-in accounts or allowing password lock for anyone makes it extra useful!
        var result = await _urlShortenerService.CreateShortLinkAsync(
            originalUrl,
            userId,
            customCode,
            title,
            expiresAtUtc,
            string.IsNullOrEmpty(linkPassword) ? null : linkPassword);

        if (!result.Success || result.ShortLink is null)
        {
            return StatusCode(result.StatusCode, new { success = false, message = result.ErrorMessage ?? "Failed to create short link." });
        }

        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var link = result.ShortLink;

        return Ok(new
        {
            success = true,
            id = link.Id,
            shortUrl = $"{baseUrl}/r/{link.ShortCode}",
            shortCode = link.ShortCode,
            hasAnalytics = link.HasAnalytics,
            isPasswordProtected = link.IsPasswordProtected,
            expiresAt = link.ExpiresAt?.ToString("yyyy-MM-dd HH:mm 'UTC'")
        });
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> Dashboard(string? q = null)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return RedirectToAction("Login", "Account");
        }

        var user = await _userService.GetUserByIdAsync(userId.Value);
        if (user is null)
        {
            return RedirectToAction("Login", "Account");
        }

        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var vm = await _urlShortenerService.GetUserDashboardAsync(user.Id, baseUrl, q);
        ViewBag.IsAdmin = user.IsAdmin;
        return View(vm);
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> Analytics(int id, int days = 14)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return RedirectToAction("Login", "Account");
        }

        var user = await _userService.GetUserByIdAsync(userId.Value);
        if (user is null)
        {
            return RedirectToAction("Login", "Account");
        }

        var vm = await _analyticsService.GetLinkAnalyticsAsync(id, user.Id, days);
        if (vm is null)
        {
            return NotFound();
        }

        ViewBag.BaseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        ViewBag.IsAdmin = user.IsAdmin;
        ViewBag.SelectedDays = Math.Clamp(days, 7, 90);
        return View(vm);
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> ExportAnalyticsCsv(int id)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return Unauthorized();
        }

        var csv = await _analyticsService.ExportLinkAnalyticsCsvAsync(id, userId.Value);
        if (csv is null)
        {
            return NotFound();
        }

        var bytes = Encoding.UTF8.GetBytes(csv);
        return File(bytes, "text/csv; charset=utf-8", $"urlforge-link-{id}-analytics.csv");
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> ApiKeys()
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return RedirectToAction("Login", "Account");
        }

        var user = await _userService.GetUserByIdAsync(userId.Value);
        if (user is null)
        {
            return RedirectToAction("Login", "Account");
        }

        var keys = await _apiKeyService.GetUserApiKeysAsync(user.Id);
        ViewBag.BaseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        ViewBag.IsAdmin = user.IsAdmin;
        return View(keys);
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> CreateApiKey(string? description = null, int? expiresInDays = null)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return Unauthorized(new { success = false, message = "Authentication required." });
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _apiKeyService.CreateApiKeyAsync(userId.Value, description, expiresInDays, ip);

        if (!result.Success || result.PlaintextKey is null || result.Summary is null)
        {
            return BadRequest(new { success = false, message = result.ErrorMessage ?? "Failed to create API key." });
        }

        return Ok(new
        {
            success = true,
            apiKey = result.PlaintextKey,
            keyPrefix = result.Summary.KeyPrefix,
            id = result.Summary.Id
        });
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> RevokeApiKey(int id)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return Unauthorized(new { success = false, message = "Authentication required." });
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var revoked = await _apiKeyService.RevokeApiKeyAsync(id, userId.Value, ip);
        return revoked
            ? Ok(new { success = true })
            : NotFound(new { success = false, message = "API key not found or already revoked." });
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> ToggleLink(int id)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return Unauthorized(new { success = false, message = "Authentication required." });
        }

        var toggled = await _urlShortenerService.ToggleLinkActiveAsync(id, userId.Value);
        return toggled
            ? Ok(new { success = true })
            : NotFound(new { success = false, message = "Link not found." });
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> DeleteLink(int id)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return Unauthorized(new { success = false, message = "Authentication required." });
        }

        var deleted = await _urlShortenerService.DeleteLinkAsync(id, userId.Value);
        return deleted
            ? Ok(new { success = true })
            : NotFound(new { success = false, message = "Link not found." });
    }

    [HttpGet]
    public IActionResult Error(int? statusCode = null)
    {
        var code = statusCode ?? Response.StatusCode;
        if (code < 400)
        {
            code = 500;
        }

        Response.StatusCode = code;

        var (title, message) = code switch
        {
            404 => ("Page not found", "The page or resource you requested does not exist."),
            403 => ("Access denied", "You do not have permission to view this resource."),
            429 => ("Too many requests", "Rate limit exceeded. Please wait a minute and try again."),
            _ => ("Something went wrong", "An unexpected error occurred while processing your request.")
        };

        return View(new Models.ViewModels.ErrorViewModel
        {
            StatusCode = code,
            Title = title,
            Message = message,
            RequestId = HttpContext.TraceIdentifier
        });
    }

    private int? GetCurrentUserId()
    {
        var raw = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return int.TryParse(raw, out var id) ? id : null;
    }

    private static DateTime? ParseExpiryPreset(string? preset)
    {
        if (string.IsNullOrWhiteSpace(preset) || string.Equals(preset, "never", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var now = DateTime.UtcNow;
        return preset switch
        {
            "1h" => now.AddHours(1),
            "24h" => now.AddHours(24),
            "7d" => now.AddDays(7),
            "30d" => now.AddDays(30),
            "90d" => now.AddDays(90),
            "1y" => now.AddYears(1),
            _ => DateTime.TryParse(preset, null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var customDate)
                ? customDate
                : null
        };
    }
}
