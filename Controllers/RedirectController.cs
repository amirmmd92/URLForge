using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using URLForge.Models.ViewModels;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

[Route("r")]
public class RedirectController : Controller
{
    private readonly IUrlShortenerService _urlShortenerService;
    private readonly IPasswordHasher _passwordHasher;

    public RedirectController(
        IUrlShortenerService urlShortenerService,
        IPasswordHasher passwordHasher)
    {
        _urlShortenerService = urlShortenerService;
        _passwordHasher = passwordHasher;
    }

    [HttpGet("{shortCode}")]
    [EnableRateLimiting("redirect")]
    public async Task<IActionResult> RedirectToOriginal(string shortCode)
    {
        var (link, errorView) = await ResolveActiveLinkAsync(shortCode);
        if (errorView is not null)
        {
            return errorView;
        }

        if (link!.IsPasswordProtected)
        {
            return View("Unlock", new UnlockLinkViewModel
            {
                ShortCode = link.ShortCode,
                Title = link.Title
            });
        }

        await RecordClickFromRequestAsync(link);
        return Redirect(link.OriginalUrl);
    }

    [HttpPost("{shortCode}/unlock")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Unlock(string shortCode, string linkPassword)
    {
        var (link, errorView) = await ResolveActiveLinkAsync(shortCode);
        if (errorView is not null)
        {
            return errorView;
        }

        if (!link!.IsPasswordProtected)
        {
            await RecordClickFromRequestAsync(link);
            return Redirect(link.OriginalUrl);
        }

        if (string.IsNullOrEmpty(linkPassword) || !_passwordHasher.VerifyPassword(linkPassword, link.PasswordHash!))
        {
            _passwordHasher.VerifyDummy("invalid-link-password");
            Response.StatusCode = StatusCodes.Status401Unauthorized;
            return View("Unlock", new UnlockLinkViewModel
            {
                ShortCode = link.ShortCode,
                Title = link.Title,
                ErrorMessage = "Incorrect passphrase. Please try again."
            });
        }

        await RecordClickFromRequestAsync(link);
        return Redirect(link.OriginalUrl);
    }

    private async Task<(Models.ShortLink? Link, IActionResult? ErrorResult)> ResolveActiveLinkAsync(string shortCode)
    {
        if (string.IsNullOrWhiteSpace(shortCode) || shortCode.Length > UrlSafetyValidator.MaxCustomCodeLength)
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
            return (null, View("Unavailable", new UnavailableLinkViewModel
            {
                ShortCode = shortCode ?? string.Empty,
                ReasonTitle = "Link not found",
                ReasonDetail = "This short code does not match any URLForge link."
            }));
        }

        var link = await _urlShortenerService.GetShortLinkByCodeAsync(shortCode);
        if (link is null)
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
            return (null, View("Unavailable", new UnavailableLinkViewModel
            {
                ShortCode = shortCode,
                ReasonTitle = "Link not found",
                ReasonDetail = "This short code does not match any active URLForge link."
            }));
        }

        if (!link.IsActive)
        {
            Response.StatusCode = StatusCodes.Status410Gone;
            return (null, View("Unavailable", new UnavailableLinkViewModel
            {
                ShortCode = link.ShortCode,
                ReasonTitle = "Link disabled",
                ReasonDetail = "This link has been deactivated by its owner or an administrator."
            }));
        }

        if (link.IsExpired)
        {
            Response.StatusCode = StatusCodes.Status410Gone;
            return (null, View("Unavailable", new UnavailableLinkViewModel
            {
                ShortCode = link.ShortCode,
                ReasonTitle = "Link expired",
                ReasonDetail = $"This link expired on {link.ExpiresAt:yyyy-MM-dd HH:mm} UTC and no longer redirects."
            }));
        }

        // Defense-in-depth: re-verify scheme & safety before issuing HTTP redirect.
        if (!UrlSafetyValidator.IsSafeRedirectUrl(link.OriginalUrl))
        {
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return (null, View("Unavailable", new UnavailableLinkViewModel
            {
                ShortCode = link.ShortCode,
                ReasonTitle = "Redirect blocked",
                ReasonDetail = "This link target failed safety validation and cannot be opened."
            }));
        }

        return (link, null);
    }

    private async Task RecordClickFromRequestAsync(Models.ShortLink link)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = Request.Headers.UserAgent.ToString();
        var referer = Request.Headers.Referer.ToString();
        await _urlShortenerService.RecordClickAsync(link, ipAddress, userAgent, referer);
    }
}
