using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using URLForge.Models;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

/// <summary>
/// RESTful API authenticated strictly via X-API-Key header (exempt from cookie antiforgery).
/// </summary>
[ApiController]
[IgnoreAntiforgeryToken]
[Route("api/v1")]
[EnableRateLimiting("api")]
public class ApiController : ControllerBase
{
    private readonly IUrlShortenerService _urlShortenerService;
    private readonly IAnalyticsService _analyticsService;
    private readonly IApiKeyService _apiKeyService;
    private readonly IConfiguration _configuration;

    public ApiController(
        IUrlShortenerService urlShortenerService,
        IAnalyticsService analyticsService,
        IApiKeyService apiKeyService,
        IConfiguration configuration)
    {
        _urlShortenerService = urlShortenerService;
        _analyticsService = analyticsService;
        _apiKeyService = apiKeyService;
        _configuration = configuration;
    }

    [HttpPost("shorten")]
    public async Task<IActionResult> Shorten([FromBody] ShortenRequest? model)
    {
        if (model is null || string.IsNullOrWhiteSpace(model.Url))
        {
            return BadRequest(new { error = "url is required." });
        }

        User? user = null;
        if (Request.Headers.TryGetValue("X-API-Key", out var apiKeyHeader))
        {
            var rawKey = apiKeyHeader.ToString().Trim();
            if (!string.IsNullOrEmpty(rawKey))
            {
                user = await _apiKeyService.AuthenticateApiKeyAsync(rawKey);
                if (user is null)
                {
                    return Unauthorized(new { error = "Invalid, revoked, or expired API key." });
                }
            }
        }

        DateTime? expiresAtUtc = model.ExpiresAtUtc;
        if (!expiresAtUtc.HasValue && model.ExpiresInDays.HasValue && model.ExpiresInDays.Value > 0)
        {
            expiresAtUtc = DateTime.UtcNow.AddDays(Math.Clamp(model.ExpiresInDays.Value, 1, 3650));
        }

        var result = await _urlShortenerService.CreateShortLinkAsync(
            model.Url,
            user?.Id,
            model.CustomCode,
            model.Title,
            expiresAtUtc,
            model.Password);

        if (!result.Success || result.ShortLink is null)
        {
            return StatusCode(result.StatusCode, new { error = result.ErrorMessage ?? "Failed to create short link." });
        }

        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var link = result.ShortLink;

        return StatusCode(StatusCodes.Status201Created, new
        {
            id = link.Id,
            shortCode = link.ShortCode,
            shortUrl = $"{baseUrl}/r/{link.ShortCode}",
            originalUrl = link.OriginalUrl,
            title = link.Title,
            hasAnalytics = link.HasAnalytics,
            isPasswordProtected = link.IsPasswordProtected,
            expiresAt = link.ExpiresAt,
            createdAt = link.CreatedAt
        });
    }

    [HttpGet("links")]
    public async Task<IActionResult> GetLinks()
    {
        var user = await AuthenticateFromHeaderAsync();
        if (user is null)
        {
            return Unauthorized(new { error = "Valid X-API-Key header is required." });
        }

        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var vm = await _urlShortenerService.GetUserDashboardAsync(user.Id, baseUrl);

        var links = vm.Links.Select(link => new
        {
            id = link.Id,
            shortCode = link.ShortCode,
            shortUrl = $"{baseUrl}/r/{link.ShortCode}",
            originalUrl = link.OriginalUrl,
            title = link.Title,
            isActive = link.IsActive,
            isExpired = link.IsExpired,
            isPasswordProtected = link.IsPasswordProtected,
            hasAnalytics = link.HasAnalytics,
            clickCount = link.ClickCount,
            expiresAt = link.ExpiresAt,
            createdAt = link.CreatedAt
        });

        return Ok(new { count = vm.Links.Count, links });
    }

    [HttpGet("links/{linkId:int}/analytics")]
    public async Task<IActionResult> GetAnalytics(int linkId, [FromQuery] int days = 14)
    {
        var user = await AuthenticateFromHeaderAsync();
        if (user is null)
        {
            return Unauthorized(new { error = "Valid X-API-Key header is required." });
        }

        var analytics = await _analyticsService.GetLinkAnalyticsAsync(linkId, user.Id, days);
        if (analytics is null)
        {
            return NotFound(new { error = "Link not found or access denied." });
        }

        return Ok(analytics);
    }

    [HttpDelete("links/{linkId:int}")]
    public async Task<IActionResult> DeleteLink(int linkId)
    {
        var user = await AuthenticateFromHeaderAsync();
        if (user is null)
        {
            return Unauthorized(new { error = "Valid X-API-Key header is required." });
        }

        var deleted = await _urlShortenerService.DeleteLinkAsync(linkId, user.Id);
        if (!deleted)
        {
            return NotFound(new { error = "Link not found or access denied." });
        }

        return Ok(new { success = true });
    }

    private async Task<User?> AuthenticateFromHeaderAsync()
    {
        if (!Request.Headers.TryGetValue("X-API-Key", out var apiKeyHeader))
        {
            return null;
        }

        var rawKey = apiKeyHeader.ToString().Trim();
        return string.IsNullOrEmpty(rawKey)
            ? null
            : await _apiKeyService.AuthenticateApiKeyAsync(rawKey);
    }
}

public sealed class ShortenRequest
{
    public string Url { get; set; } = string.Empty;
    public string? CustomCode { get; set; }
    public string? Title { get; set; }
    public int? ExpiresInDays { get; set; }
    public DateTime? ExpiresAtUtc { get; set; }
    public string? Password { get; set; }
}
