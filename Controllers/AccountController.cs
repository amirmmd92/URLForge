using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using URLForge.Models;
using URLForge.Models.ViewModels;
using URLForge.Security;
using URLForge.Services;

namespace URLForge.Controllers;

public class AccountController : Controller
{
    private readonly IUserService _userService;
    private readonly IOtpService _otpService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IAuditLogService _auditLog;
    private readonly SecurityOptions _securityOptions;
    private readonly EmailOptions _emailOptions;
    private readonly IHostEnvironment _environment;

    public AccountController(
        IUserService userService,
        IOtpService otpService,
        IPasswordHasher passwordHasher,
        IAuditLogService auditLog,
        IOptions<SecurityOptions> securityOptions,
        IOptions<EmailOptions> emailOptions,
        IHostEnvironment environment)
    {
        _userService = userService;
        _otpService = otpService;
        _passwordHasher = passwordHasher;
        _auditLog = auditLog;
        _securityOptions = securityOptions.Value;
        _emailOptions = emailOptions.Value;
        _environment = environment;
    }

    private string PendingCookieName => _environment.IsDevelopment() ? ".Cum2.Pending" : "__Host-Cum2.Pending";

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

        if (_emailOptions.RequireEmailVerification && !result.User.EmailVerified)
        {
            var issued = await _otpService.IssueAndSendAsync(result.User, OtpPurposes.VerifyEmail, ip);
            SetPendingChallenge(result.User.Id, OtpPurposes.VerifyEmail, rememberMe, returnUrl);
            if (!issued.Success && !issued.RateLimited)
            {
                TempData["OtpError"] = issued.ErrorMessage;
            }
            else if (issued.RateLimited)
            {
                TempData["OtpNotice"] = issued.ErrorMessage;
            }

            return RedirectToAction(nameof(VerifyOtp));
        }

        if (result.User.TwoFactorEnabled)
        {
            var issued = await _otpService.IssueAndSendAsync(result.User, OtpPurposes.Login2Fa, ip);
            if (!issued.Success && !issued.RateLimited)
            {
                ViewBag.Error = issued.ErrorMessage ?? "Could not send sign-in verification code.";
                ViewBag.ReturnUrl = returnUrl;
                ViewBag.Username = username;
                return View();
            }

            SetPendingChallenge(result.User.Id, OtpPurposes.Login2Fa, rememberMe, returnUrl);
            if (issued.RateLimited)
            {
                TempData["OtpNotice"] = issued.ErrorMessage;
            }

            return RedirectToAction(nameof(VerifyOtp));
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

        ViewBag.RequireEmailVerification = _emailOptions.RequireEmailVerification;
        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Register(string username, string email, string password, string confirmPassword)
    {
        ViewBag.Username = username;
        ViewBag.Email = email;
        ViewBag.RequireEmailVerification = _emailOptions.RequireEmailVerification;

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

        if (_emailOptions.RequireEmailVerification)
        {
            var issued = await _otpService.IssueAndSendAsync(result.User, OtpPurposes.VerifyEmail, ip);
            SetPendingChallenge(result.User.Id, OtpPurposes.VerifyEmail, rememberMe: false, returnUrl: null);
            TempData["OtpNotice"] = issued.Success
                ? "We sent a 6-digit verification code to your email address."
                : (issued.ErrorMessage ?? "Account created. Use Resend once SMTP is ready.");
            return RedirectToAction(nameof(VerifyOtp));
        }

        await SignInUserAsync(result.User, rememberMe: false);
        TempData["Notice"] = result.User.IsAdmin
            ? "Account created. You have been assigned initial administrator privileges."
            : "Account created. Welcome to Cum2.";

        return RedirectToAction("Dashboard", "Home");
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult ForgotPassword()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            return RedirectToAction(nameof(Security));
        }

        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("otp-send")]
    public async Task<IActionResult> ForgotPassword(string email)
    {
        var cleanEmail = (email ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cleanEmail))
        {
            ViewBag.Error = "Enter your email address.";
            return View();
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var user = await _userService.GetUserByEmailAsync(cleanEmail);

        if (user is not null)
        {
            var issued = await _otpService.IssueAndSendAsync(user, OtpPurposes.ResetPassword, ip);
            SetPendingChallenge(user.Id, OtpPurposes.ResetPassword, rememberMe: false, returnUrl: null);
            if (!issued.Success && issued.RateLimited)
            {
                TempData["OtpNotice"] = issued.ErrorMessage;
            }
        }
        else
        {
            // Issue a decoy encrypted challenge cookie so existence of an email cannot be inferred.
            ClearPendingChallenge();
            ViewBag.SentNotice = "If an account matches that email address, a 6-digit reset code has been sent.";
            return View();
        }

        TempData["OtpNotice"] = "If an account matches that email address, a 6-digit reset code has been sent.";
        return RedirectToAction(nameof(VerifyOtp));
    }

    [HttpGet]
    [AllowAnonymous]
    public async Task<IActionResult> VerifyOtp()
    {
        var challenge = ReadPendingChallenge();
        if (challenge is null)
        {
            return RedirectToAction(nameof(Login));
        }

        var user = await _userService.GetUserByIdAsync(challenge.UserId);
        if (user is null)
        {
            ClearPendingChallenge();
            return RedirectToAction(nameof(Login));
        }

        var cooldown = await _otpService.GetCooldownSecondsRemainingAsync(user.Id, challenge.Purpose);
        var vm = BuildVerifyViewModel(
            user,
            challenge.Purpose,
            cooldown,
            errorMessage: TempData["OtpError"] as string,
            statusMessage: TempData["OtpNotice"] as string);

        return View(vm);
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("otp-verify")]
    public async Task<IActionResult> VerifyOtp(string code, string? newPassword = null, string? confirmPassword = null)
    {
        var challenge = ReadPendingChallenge();
        if (challenge is null)
        {
            return RedirectToAction(nameof(Login));
        }

        var user = await _userService.GetUserByIdAsync(challenge.UserId);
        if (user is null)
        {
            ClearPendingChallenge();
            return RedirectToAction(nameof(Login));
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        // For password resets, validate password confirmation & policy BEFORE consuming the OTP code.
        if (challenge.Purpose == OtpPurposes.ResetPassword)
        {
            if (string.IsNullOrEmpty(newPassword) || !string.Equals(newPassword, confirmPassword, StringComparison.Ordinal))
            {
                var cooldown = await _otpService.GetCooldownSecondsRemainingAsync(user.Id, challenge.Purpose);
                return View(BuildVerifyViewModel(user, challenge.Purpose, cooldown, errorMessage: "New passwords do not match."));
            }

            var (validPolicy, policyError) = _passwordHasher.ValidatePasswordPolicy(user.Username, user.Email, newPassword);
            if (!validPolicy)
            {
                var cooldown = await _otpService.GetCooldownSecondsRemainingAsync(user.Id, challenge.Purpose);
                return View(BuildVerifyViewModel(user, challenge.Purpose, cooldown, errorMessage: policyError));
            }
        }

        var verification = await _otpService.VerifyAsync(user.Id, challenge.Purpose, code, ip);
        if (!verification.Success)
        {
            var cooldown = await _otpService.GetCooldownSecondsRemainingAsync(user.Id, challenge.Purpose);
            return View(BuildVerifyViewModel(user, challenge.Purpose, cooldown, errorMessage: verification.ErrorMessage));
        }

        ClearPendingChallenge();

        if (challenge.Purpose == OtpPurposes.ResetPassword)
        {
            var (resetOk, resetError) = await _userService.ResetPasswordAsync(user.Id, newPassword!, ip);
            if (!resetOk)
            {
                ViewBag.Error = resetError ?? "Could not reset password.";
                return View(nameof(ForgotPassword));
            }

            TempData["Notice"] = "Password reset successfully. Sign in with your new password.";
            return RedirectToAction(nameof(Login));
        }

        if (challenge.Purpose == OtpPurposes.VerifyEmail)
        {
            await _userService.MarkEmailVerifiedAsync(user.Id, ip);
            user = await _userService.GetUserByIdAsync(user.Id) ?? user;
        }

        await SignInUserAsync(user, challenge.RememberMe);
        TempData["Notice"] = challenge.Purpose == OtpPurposes.VerifyEmail
            ? (user.IsAdmin
                ? "Email verified. You have been assigned initial administrator privileges."
                : "Email verified. Welcome to Cum2.")
            : "Signed in successfully.";

        return RedirectToLocal(challenge.ReturnUrl);
    }

    [HttpPost]
    [AllowAnonymous]
    [EnableRateLimiting("otp-send")]
    public async Task<IActionResult> ResendOtp()
    {
        var challenge = ReadPendingChallenge();
        if (challenge is null)
        {
            return RedirectToAction(nameof(Login));
        }

        var user = await _userService.GetUserByIdAsync(challenge.UserId);
        if (user is null)
        {
            ClearPendingChallenge();
            return RedirectToAction(nameof(Login));
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var issued = await _otpService.IssueAndSendAsync(user, challenge.Purpose, ip);
        if (issued.Success)
        {
            // Refresh pending cookie lifetime so the newly sent code can be entered.
            SetPendingChallenge(user.Id, challenge.Purpose, challenge.RememberMe, challenge.ReturnUrl);
            TempData["OtpNotice"] = "A new 6-digit verification code has been sent to your email.";
        }
        else
        {
            TempData["OtpError"] = issued.ErrorMessage ?? "Could not resend code right now.";
        }

        return RedirectToAction(nameof(VerifyOtp));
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
        ViewBag.SmtpEnabled = _emailOptions.Enabled || _environment.IsDevelopment();
        return View(user);
    }

    [Authorize]
    [HttpPost]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> ToggleTwoFactor(bool enable)
    {
        var user = await GetCurrentUserAsync();
        if (user is null)
        {
            return RedirectToAction(nameof(Login));
        }

        ViewBag.IsAdmin = user.IsAdmin;
        ViewBag.SmtpEnabled = _emailOptions.Enabled || _environment.IsDevelopment();

        if (enable && !user.EmailVerified)
        {
            ViewBag.Error = "Verify your email address before enabling email two-step verification.";
            return View("Security", user);
        }

        if (enable && !_emailOptions.Enabled && !_environment.IsDevelopment())
        {
            ViewBag.Error = "Email delivery is not configured on this server yet.";
            return View("Security", user);
        }

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        await _userService.SetTwoFactorEnabledAsync(user.Id, enable, ip);
        user = await _userService.GetUserByIdAsync(user.Id) ?? user;

        ViewBag.Success = enable
            ? "Email OTP two-step verification is now enabled for future sign-ins."
            : "Email OTP two-step verification has been disabled.";
        return View("Security", user);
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
        ViewBag.SmtpEnabled = _emailOptions.Enabled || _environment.IsDevelopment();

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

    private VerifyOtpViewModel BuildVerifyViewModel(
        User user,
        string purpose,
        int cooldownSeconds,
        string? errorMessage = null,
        string? statusMessage = null)
    {
        var (heading, subheading, submitLabel, requirePassword) = purpose switch
        {
            OtpPurposes.VerifyEmail => (
                "Verify your email",
                $"Enter the 6-digit code sent to {OtpService.MaskEmail(user.Email)} to activate your account.",
                "Verify email",
                false),
            OtpPurposes.Login2Fa => (
                "Two-step verification",
                $"Enter the 6-digit sign-in code sent to {OtpService.MaskEmail(user.Email)}.",
                "Verify and sign in",
                false),
            OtpPurposes.ResetPassword => (
                "Reset your password",
                $"Enter the 6-digit code sent to {OtpService.MaskEmail(user.Email)} and choose a new password.",
                "Reset password",
                true),
            _ => (
                "Enter verification code",
                $"Enter the 6-digit code sent to {OtpService.MaskEmail(user.Email)}.",
                "Verify code",
                false)
        };

        return new VerifyOtpViewModel
        {
            Purpose = purpose,
            MaskedEmail = OtpService.MaskEmail(user.Email),
            Heading = heading,
            Subheading = subheading,
            SubmitLabel = submitLabel,
            PostAction = "/Account/VerifyOtp",
            ExpiryMinutes = Math.Clamp(_emailOptions.OtpExpiryMinutes, 3, 30),
            CooldownSecondsRemaining = cooldownSeconds,
            ErrorMessage = errorMessage,
            StatusMessage = statusMessage,
            RequireNewPassword = requirePassword
        };
    }

    private void SetPendingChallenge(int userId, string purpose, bool rememberMe, string? returnUrl)
    {
        var safeReturnUrl = !string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl) ? returnUrl : null;
        var expiryMinutes = Math.Clamp(_emailOptions.OtpExpiryMinutes, 3, 30) + 5;
        var expiresUtc = DateTime.UtcNow.AddMinutes(expiryMinutes);
        var protectedToken = _otpService.ProtectChallenge(new OtpPendingChallenge(userId, purpose, rememberMe, safeReturnUrl, expiresUtc));

        Response.Cookies.Append(PendingCookieName, protectedToken, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            Secure = !_environment.IsDevelopment(),
            Expires = new DateTimeOffset(expiresUtc)
        });
    }

    private OtpPendingChallenge? ReadPendingChallenge()
    {
        return Request.Cookies.TryGetValue(PendingCookieName, out var token)
            ? _otpService.UnprotectChallenge(token)
            : null;
    }

    private void ClearPendingChallenge()
    {
        Response.Cookies.Delete(PendingCookieName, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            Secure = !_environment.IsDevelopment()
        });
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
