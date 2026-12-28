using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using URLForge.Models;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

public class AccountController : Controller
{
    private readonly IUserService _userService;
    private readonly IAuditLogService _auditLog;
    private readonly SecurityOptions _securityOptions;

    public AccountController(
        IUserService userService,
        IAuditLogService auditLog,
        IOptions<SecurityOptions> securityOptions)
    {
        _userService = userService;
        _auditLog = auditLog;
        _securityOptions = securityOptions.Value;
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult Login(string? returnUrl = null)
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            return RedirectToLocal(returnUrl);
        }

        ViewBag.ReturnUrl = returnUrl;
        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Login(string username, string password, bool rememberMe = false, string? returnUrl = null)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            ViewBag.Error = "Username (or email) and password are required.";
            ViewBag.ReturnUrl = returnUrl;
            ViewBag.Username = username;
            return View();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _userService.LoginAsync(username, password, ip);

        if (!result.Success || result.User is null)
        {
            ViewBag.Error = result.ErrorMessage ?? "Invalid username or password.";
            ViewBag.ReturnUrl = returnUrl;
            ViewBag.Username = username;
            return View();
        }

        await SignInUserAsync(result.User, rememberMe);
        return RedirectToLocal(returnUrl);
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult Register()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            return RedirectToAction("Dashboard", "Home");
        }

        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Register(string username, string email, string password, string confirmPassword)
    {
        ViewBag.Username = username;
        ViewBag.Email = email;

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) ||
            string.IsNullOrEmpty(password) || string.IsNullOrEmpty(confirmPassword))
        {
            ViewBag.Error = "All fields are required.";
            return View();
        }

        if (!string.Equals(password, confirmPassword, StringComparison.Ordinal))
        {
            ViewBag.Error = "Passwords do not match.";
            return View();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _userService.RegisterAsync(username, email, password, ip);

        if (!result.Success || result.User is null)
        {
            ViewBag.Error = result.ErrorMessage ?? "Could not create account.";
            return View();
        }

        // Fixed bug: also includes Admin claim if this user is the initial auto-admin!
        await SignInUserAsync(result.User, rememberMe: false);
        TempData["Notice"] = result.User.IsAdmin
            ? "Account created. You have been assigned initial administrator privileges."
            : "Account created. Welcome to URLForge.";

        return RedirectToAction("Dashboard", "Home");
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> Security()
    {
        var user = await GetCurrentUserAsync();
        if (user is null)
        {
            return RedirectToAction(nameof(Login));
        }

        ViewBag.IsAdmin = user.IsAdmin;
        return View(user);
    }

    [Authorize]
    [HttpPost]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> ChangePassword(string currentPassword, string newPassword, string confirmPassword)
    {
        var user = await GetCurrentUserAsync();
        if (user is null)
        {
            return RedirectToAction(nameof(Login));
        }

        ViewBag.IsAdmin = user.IsAdmin;

        if (!string.Equals(newPassword, confirmPassword, StringComparison.Ordinal))
        {
            ViewBag.Error = "New passwords do not match.";
            return View("Security", user);
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var (success, error) = await _userService.ChangePasswordAsync(user.Id, currentPassword, newPassword, ip);
        if (!success)
        {
            ViewBag.Error = error ?? "Could not update password.";
            return View("Security", user);
        }

        // Re-sign in with the newly rotated SecurityStamp so this session stays active while all others expire.
        var refreshed = await _userService.GetUserByIdAsync(user.Id);
        if (refreshed is not null)
        {
            await SignInUserAsync(refreshed, rememberMe: false);
            user = refreshed;
        }

        ViewBag.Success = "Password updated. All other active sessions have been signed out.";
        return View("Security", user);
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> SignOutAllSessions()
    {
        var user = await GetCurrentUserAsync();
        if (user is null)
        {
            return RedirectToAction(nameof(Login));
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        await _userService.RotateSecurityStampAsync(user.Id, ip);
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction(nameof(Login));
    }

    [Authorize]
    [HttpPost]
    public async Task<IActionResult> Logout()
    {
        var userIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (int.TryParse(userIdClaim, out var userId))
        {
            await _auditLog.LogAsync("auth.logout", userId, User.Identity?.Name, null, HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult AccessDenied()
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return View();
    }

    private async Task SignInUserAsync(User user, bool rememberMe)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Username),
            new(ClaimTypes.Email, user.Email),
            new(Program.ClaimSecurityStamp, user.SecurityStamp)
        };

        if (user.IsAdmin)
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var duration = rememberMe
            ? TimeSpan.FromHours(Math.Clamp(_securityOptions.SessionTimeoutHours, 1, 24 * 30))
            : TimeSpan.FromHours(12);

        var props = new AuthenticationProperties
        {
            IsPersistent = rememberMe,
            IssuedUtc = DateTimeOffset.UtcNow,
            ExpiresUtc = DateTimeOffset.UtcNow.Add(duration)
        };

        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            props);
    }

    private async Task<User?> GetCurrentUserAsync()
    {
        var userIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return int.TryParse(userIdClaim, out var userId)
            ? await _userService.GetUserByIdAsync(userId)
            : null;
    }

    private IActionResult RedirectToLocal(string? returnUrl)
    {
        if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
        {
            return Redirect(returnUrl);
        }

        return RedirectToAction("Dashboard", "Home");
    }
}
