using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using URLForge.Data;
using URLForge.Models.ViewModels;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

[Authorize(Policy = "AdminOnly")]
[Route("admin")]
public class AdminController : Controller
{
    private readonly ApplicationDbContext _context;
    private readonly IUserService _userService;
    private readonly IUrlShortenerService _urlShortenerService;
    private readonly IConfiguration _configuration;

    public AdminController(
        ApplicationDbContext context,
        IUserService userService,
        IUrlShortenerService urlShortenerService,
        IConfiguration configuration)
    {
        _context = context;
        _userService = userService;
        _urlShortenerService = urlShortenerService;
        _configuration = configuration;
    }

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var now = DateTime.UtcNow;
        var recentLogs = await _context.SecurityAuditLogs
            .AsNoTracking()
            .OrderByDescending(l => l.CreatedAt)
            .Take(20)
            .Select(l => new AdminAuditItem
            {
                Id = l.Id,
                EventType = l.EventType,
                ActorUsername = l.User != null ? l.User.Username : null,
                Subject = l.Subject,
                Detail = l.Detail,
                CreatedAt = l.CreatedAt
            })
            .ToListAsync();

        var stats = new AdminStatsViewModel
        {
            TotalUsers = await _context.Users.CountAsync(),
            AdminUsers = await _context.Users.CountAsync(u => u.IsAdmin),
            TotalLinks = await _context.ShortLinks.CountAsync(),
            ActiveLinks = await _context.ShortLinks.CountAsync(s => s.IsActive && (!s.ExpiresAt.HasValue || s.ExpiresAt > now)),
            TotalClicks = await _context.ClickAnalytics.CountAsync(),
            ActiveApiKeys = await _context.ApiKeys.CountAsync(k => k.IsActive && (!k.ExpiresAt.HasValue || k.ExpiresAt > now)),
            ProtectedLinks = await _context.ShortLinks.CountAsync(s => s.PasswordHash != null),
            RecentAuditLogs = recentLogs
        };

        ViewBag.IsAdmin = true;
        return View(stats);
    }

    [HttpGet("users")]
    public async Task<IActionResult> Users(string? q = null)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var users = await _userService.GetAdminUsersAsync(q);
        ViewBag.SearchQuery = q;
        ViewBag.CurrentUserId = GetCurrentUserId();
        ViewBag.IsAdmin = true;
        return View(users);
    }

    [HttpGet("links")]
    public async Task<IActionResult> Links(string? q = null)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var links = await _urlShortenerService.GetAdminLinksAsync(q);
        ViewBag.SearchQuery = q;
        ViewBag.BaseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        ViewBag.IsAdmin = true;
        return View(links);
    }

    [HttpPost("users/{userId:int}/toggle-admin")]
    public async Task<IActionResult> ToggleAdmin(int userId)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var currentUserId = GetCurrentUserId();
        if (!currentUserId.HasValue || currentUserId.Value == userId)
        {
            return BadRequest(new { success = false, error = "You cannot modify your own administrator role." });
        }

        var target = await _userService.GetUserByIdAsync(userId);
        if (target is null)
        {
            return NotFound(new { success = false, error = "User not found." });
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var updated = await _userService.SetAdminStatusAsync(userId, !target.IsAdmin, currentUserId.Value, ip);
        return Ok(new { success = updated, isAdmin = !target.IsAdmin });
    }

    [HttpPost("users/{userId:int}/delete")]
    public async Task<IActionResult> DeleteUser(int userId)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var currentUserId = GetCurrentUserId();
        if (!currentUserId.HasValue)
        {
            return Forbid();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var (success, error) = await _userService.DeleteUserAsync(userId, currentUserId.Value, ip);
        return success
            ? Ok(new { success = true })
            : BadRequest(new { success = false, error = error ?? "Could not delete user." });
    }

    [HttpPost("links/{linkId:int}/toggle")]
    public async Task<IActionResult> ToggleLink(int linkId, [FromQuery] bool active)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var currentUserId = GetCurrentUserId();
        if (!currentUserId.HasValue)
        {
            return Forbid();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var updated = await _urlShortenerService.SetLinkActiveAdminAsync(linkId, active, currentUserId.Value, ip);
        return updated
            ? Ok(new { success = true, isActive = active })
            : NotFound(new { success = false, error = "Link not found." });
    }

    [HttpPost("links/{linkId:int}/delete")]
    public async Task<IActionResult> DeleteLink(int linkId)
    {
        if (!await VerifyAdminInDbAsync())
        {
            return Forbid();
        }

        var currentUserId = GetCurrentUserId();
        if (!currentUserId.HasValue)
        {
            return Forbid();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var deleted = await _urlShortenerService.HardDeleteLinkAdminAsync(linkId, currentUserId.Value, ip);
        return deleted
            ? Ok(new { success = true })
            : NotFound(new { success = false, error = "Link not found." });
    }

    private async Task<bool> VerifyAdminInDbAsync()
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
        {
            return false;
        }

        var user = await _userService.GetUserByIdAsync(userId.Value);
        return user?.IsAdmin == true;
    }

    private int? GetCurrentUserId()
    {
        var raw = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return int.TryParse(raw, out var id) ? id : null;
    }
}
