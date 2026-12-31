using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using URLForge.Data;
using URLForge.Models;
using URLForge.Models.ViewModels;
using URLForge.Security;

namespace URLForge.Services;

public interface IUserService
{
    Task<AuthResult> RegisterAsync(string username, string email, string password, string? ipAddress = null);
    Task<AuthResult> LoginAsync(string username, string password, string? ipAddress = null);
    Task<User?> GetUserByIdAsync(int userId);
    Task<User?> GetUserByEmailAsync(string email);
    Task<bool> MarkEmailVerifiedAsync(int userId, string? ipAddress = null);
    Task<bool> SetTwoFactorEnabledAsync(int userId, bool enabled, string? ipAddress = null);
    Task<(bool Success, string? ErrorMessage)> ResetPasswordAsync(int userId, string newPassword, string? ipAddress = null);
    Task<bool> SetAdminStatusAsync(int targetUserId, bool isAdmin, int actorUserId, string? ipAddress = null);
    Task<(bool Success, string? ErrorMessage)> ChangePasswordAsync(int userId, string currentPassword, string newPassword, string? ipAddress = null);
    Task<bool> RotateSecurityStampAsync(int userId, string? ipAddress = null);
    Task<(bool Success, string? ErrorMessage)> DeleteUserAsync(int targetUserId, int actorUserId, string? ipAddress = null);
    Task<List<AdminUserSummary>> GetAdminUsersAsync(string? searchQuery = null);
}

public sealed class UserService : IUserService
{
    private const string FirstAdminSettingKey = "FirstAdminCreated";

    private readonly ApplicationDbContext _context;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenCrypto _tokenCrypto;
    private readonly IAuditLogService _auditLog;
    private readonly SecurityOptions _securityOptions;
    private readonly ILogger<UserService> _logger;

    public UserService(
        ApplicationDbContext context,
        IPasswordHasher passwordHasher,
        ITokenCrypto tokenCrypto,
        IAuditLogService auditLog,
        IOptions<SecurityOptions> securityOptions,
        ILogger<UserService> logger)
    {
        _context = context;
        _passwordHasher = passwordHasher;
        _tokenCrypto = tokenCrypto;
        _auditLog = auditLog;
        _securityOptions = securityOptions.Value;
        _logger = logger;
    }

    public async Task<AuthResult> RegisterAsync(string username, string email, string password, string? ipAddress = null)
    {
        var cleanUsername = (username ?? string.Empty).Trim();
        var cleanEmail = (email ?? string.Empty).Trim();

        if (cleanUsername.Length < 3 || cleanUsername.Length > 32)
        {
            return new AuthResult(false, null, "Username must be between 3 and 32 characters.");
        }

        if (!cleanUsername.All(c => char.IsLetterOrDigit(c) || c is '_' or '-' or '.'))
        {
            return new AuthResult(false, null, "Username may only contain letters, numbers, dots, hyphens, and underscores.");
        }

        if (cleanEmail.Length > 256 || !IsValidEmail(cleanEmail))
        {
            return new AuthResult(false, null, "Enter a valid email address.");
        }

        var (validPassword, passwordError) = _passwordHasher.ValidatePasswordPolicy(cleanUsername, cleanEmail, password);
        if (!validPassword)
        {
            return new AuthResult(false, null, passwordError);
        }

        var normalizedUsername = cleanUsername.ToUpperInvariant();
        var normalizedEmail = cleanEmail.ToUpperInvariant();
        var passwordHash = _passwordHasher.HashPassword(password);
        var securityStamp = _tokenCrypto.GenerateSecurityStamp();

        try
        {
            // Serializable transaction + unique AppSettings key eliminates the first-admin race condition.
            await using var transaction = await _context.Database.BeginTransactionAsync(IsolationLevel.Serializable);

            if (await _context.Users.AnyAsync(u => u.NormalizedUsername == normalizedUsername))
            {
                return new AuthResult(false, null, "An account with that username or email already exists.");
            }

            if (await _context.Users.AnyAsync(u => u.NormalizedEmail == normalizedEmail))
            {
                return new AuthResult(false, null, "An account with that username or email already exists.");
            }

            var makeAdmin = false;
            if (_securityOptions.AllowFirstUserAutoAdmin)
            {
                var firstAdminClaimed = await _context.AppSettings.AnyAsync(s => s.Key == FirstAdminSettingKey);
                var anyUsers = await _context.Users.AnyAsync();
                if (!firstAdminClaimed && !anyUsers)
                {
                    _context.AppSettings.Add(new AppSettings
                    {
                        Key = FirstAdminSettingKey,
                        Value = "true",
                        UpdatedAt = DateTime.UtcNow
                    });
                    makeAdmin = true;
                }
            }

            var user = new User
            {
                Username = cleanUsername,
                NormalizedUsername = normalizedUsername,
                Email = cleanEmail,
                NormalizedEmail = normalizedEmail,
                PasswordHash = passwordHash,
                SecurityStamp = securityStamp,
                IsAdmin = makeAdmin,
                CreatedAt = DateTime.UtcNow,
                LastLoginAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();
            await transaction.CommitAsync();

            await _auditLog.LogAsync(
                makeAdmin ? "user.register.first_admin" : "user.register",
                user.Id,
                user.Username,
                makeAdmin ? "Initial administrator account created" : "Account created",
                ipAddress);

            return new AuthResult(true, user, null);
        }
        catch (DbUpdateException ex)
        {
            _logger.LogWarning(ex, "Registration conflict for username");
            return new AuthResult(false, null, "An account with that username or email already exists.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error during user registration");
            return new AuthResult(false, null, "Could not create account right now. Please try again.");
        }
    }

    public async Task<AuthResult> LoginAsync(string username, string password, string? ipAddress = null)
    {
        var cleanIdentifier = (username ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(cleanIdentifier) || string.IsNullOrEmpty(password))
        {
            return new AuthResult(false, null, "Username and password are required.");
        }

        if (password.Length > PasswordHasher.MaxPasswordLength)
        {
            _passwordHasher.VerifyDummy("invalid");
            return new AuthResult(false, null, "Invalid username or password.");
        }

        var normalized = cleanIdentifier.ToUpperInvariant();
        var user = await _context.Users
            .FirstOrDefaultAsync(u => u.NormalizedUsername == normalized || u.NormalizedEmail == normalized);

        if (user is null)
        {
            // Equalize timing to avoid username enumeration via response latency.
            _passwordHasher.VerifyDummy(password);
            await _auditLog.LogAsync("auth.login.failed", null, cleanIdentifier, "Unknown account", ipAddress);
            return new AuthResult(false, null, "Invalid username or password.");
        }

        var now = DateTime.UtcNow;
        if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value > now)
        {
            _passwordHasher.VerifyDummy(password);
            var remaining = Math.Max(1, (int)Math.Ceiling((user.LockoutEndUtc.Value - now).TotalMinutes));
            await _auditLog.LogAsync("auth.login.blocked_lockout", user.Id, user.Username, $"Locked for {remaining}m", ipAddress);
            return new AuthResult(false, null, $"Account temporarily locked. Try again in {remaining} minute(s).", IsLockedOut: true);
        }

        var valid = _passwordHasher.VerifyPassword(password, user.PasswordHash);
        if (!valid)
        {
            user.FailedLoginAttempts++;
            var maxAttempts = Math.Max(3, _securityOptions.MaxFailedLoginAttempts);
            if (user.FailedLoginAttempts >= maxAttempts)
            {
                var lockoutMinutes = Math.Max(1, _securityOptions.LockoutMinutes);
                user.LockoutEndUtc = now.AddMinutes(lockoutMinutes);
                user.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();
                await _auditLog.LogAsync("auth.lockout", user.Id, user.Username, $"Locked for {lockoutMinutes}m after repeated failures", ipAddress);
                return new AuthResult(false, null, $"Too many failed attempts. Account locked for {lockoutMinutes} minute(s).", IsLockedOut: true);
            }

            await _context.SaveChangesAsync();
            await _auditLog.LogAsync("auth.login.failed", user.Id, user.Username, $"Attempt {user.FailedLoginAttempts}/{maxAttempts}", ipAddress);
            return new AuthResult(false, null, "Invalid username or password.");
        }

        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        user.LastLoginAt = now;

        if (_passwordHasher.NeedsRehash(user.PasswordHash))
        {
            user.PasswordHash = _passwordHasher.HashPassword(password);
        }

        if (string.IsNullOrEmpty(user.SecurityStamp))
        {
            user.SecurityStamp = _tokenCrypto.GenerateSecurityStamp();
        }

        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("auth.login.success", user.Id, user.Username, null, ipAddress);
        return new AuthResult(true, user, null);
    }

    public async Task<User?> GetUserByIdAsync(int userId)
    {
        return await _context.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId);
    }

    public async Task<User?> GetUserByEmailAsync(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return null;
        }

        var normalized = email.Trim().ToUpperInvariant();
        return await _context.Users.AsNoTracking().FirstOrDefaultAsync(u => u.NormalizedEmail == normalized);
    }

    public async Task<bool> MarkEmailVerifiedAsync(int userId, string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
        {
            return false;
        }

        user.EmailVerified = true;
        user.EmailVerifiedAt = DateTime.UtcNow;
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("user.email_verified", user.Id, user.Username, null, ipAddress);
        return true;
    }

    public async Task<bool> SetTwoFactorEnabledAsync(int userId, bool enabled, string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
        {
            return false;
        }

        user.TwoFactorEnabled = enabled;
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync(
            enabled ? "auth.2fa.enabled" : "auth.2fa.disabled",
            user.Id,
            user.Username,
            "Email OTP",
            ipAddress);
        return true;
    }

    public async Task<(bool Success, string? ErrorMessage)> ResetPasswordAsync(int userId, string newPassword, string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
        {
            return (false, "Account not found.");
        }

        var (isValid, error) = _passwordHasher.ValidatePasswordPolicy(user.Username, user.Email, newPassword);
        if (!isValid)
        {
            return (false, error);
        }

        user.PasswordHash = _passwordHasher.HashPassword(newPassword);
        user.SecurityStamp = _tokenCrypto.GenerateSecurityStamp();
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        if (!user.EmailVerified)
        {
            user.EmailVerified = true;
            user.EmailVerifiedAt = DateTime.UtcNow;
        }

        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("auth.password_reset.success", user.Id, user.Username, "Verified via Email OTP", ipAddress);
        return (true, null);
    }

    public async Task<bool> SetAdminStatusAsync(int targetUserId, bool isAdmin, int actorUserId, string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == targetUserId);
        if (user is null)
        {
            return false;
        }

        user.IsAdmin = isAdmin;
        user.SecurityStamp = _tokenCrypto.GenerateSecurityStamp(); // Force claim refresh / re-auth on privilege change.
        await _context.SaveChangesAsync();

        await _auditLog.LogAsync(
            isAdmin ? "admin.role.granted" : "admin.role.revoked",
            actorUserId,
            user.Username,
            $"TargetUserId={targetUserId}",
            ipAddress);

        return true;
    }

    public async Task<(bool Success, string? ErrorMessage)> ChangePasswordAsync(
        int userId,
        string currentPassword,
        string newPassword,
        string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
        {
            return (false, "Account not found.");
        }

        if (!_passwordHasher.VerifyPassword(currentPassword, user.PasswordHash))
        {
            await _auditLog.LogAsync("auth.password_change.failed", userId, user.Username, "Current password mismatch", ipAddress);
            return (false, "Current password is incorrect.");
        }

        var (isValid, error) = _passwordHasher.ValidatePasswordPolicy(user.Username, user.Email, newPassword);
        if (!isValid)
        {
            return (false, error);
        }

        if (string.Equals(currentPassword, newPassword, StringComparison.Ordinal))
        {
            return (false, "New password must be different from your current password.");
        }

        user.PasswordHash = _passwordHasher.HashPassword(newPassword);
        user.SecurityStamp = _tokenCrypto.GenerateSecurityStamp();
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        await _context.SaveChangesAsync();

        await _auditLog.LogAsync("auth.password_change.success", userId, user.Username, "Security stamp rotated", ipAddress);
        return (true, null);
    }

    public async Task<bool> RotateSecurityStampAsync(int userId, string? ipAddress = null)
    {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == userId);
        if (user is null)
        {
            return false;
        }

        user.SecurityStamp = _tokenCrypto.GenerateSecurityStamp();
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("auth.sessions.revoked", userId, user.Username, "All active sessions invalidated", ipAddress);
        return true;
    }

    public async Task<(bool Success, string? ErrorMessage)> DeleteUserAsync(int targetUserId, int actorUserId, string? ipAddress = null)
    {
        if (targetUserId == actorUserId)
        {
            return (false, "You cannot delete your own account from the admin panel.");
        }

        var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == targetUserId);
        if (user is null)
        {
            return (false, "User not found.");
        }

        var deletedUsername = user.Username;
        _context.Users.Remove(user);
        await _context.SaveChangesAsync();

        await _auditLog.LogAsync("admin.user.deleted", actorUserId, deletedUsername, $"TargetUserId={targetUserId}", ipAddress);
        return (true, null);
    }

    public async Task<List<AdminUserSummary>> GetAdminUsersAsync(string? searchQuery = null)
    {
        var query = _context.Users.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            var term = searchQuery.Trim().ToUpperInvariant();
            query = query.Where(u => u.NormalizedUsername.Contains(term) || u.NormalizedEmail.Contains(term));
        }

        return await query
            .OrderByDescending(u => u.CreatedAt)
            .Select(u => new AdminUserSummary
            {
                Id = u.Id,
                Username = u.Username,
                Email = u.Email,
                IsAdmin = u.IsAdmin,
                LinkCount = u.ShortLinks.Count,
                ActiveApiKeyCount = u.ApiKeys.Count(k => k.IsActive && (!k.ExpiresAt.HasValue || k.ExpiresAt > DateTime.UtcNow)),
                FailedLoginAttempts = u.FailedLoginAttempts,
                LockoutEndUtc = u.LockoutEndUtc,
                CreatedAt = u.CreatedAt,
                LastLoginAt = u.LastLoginAt
            })
            .ToListAsync();
    }
    private static readonly System.ComponentModel.DataAnnotations.EmailAddressAttribute EmailValidator = new();

    private static bool IsValidEmail(string email)
    {
        return !string.IsNullOrWhiteSpace(email)
            && !email.Any(char.IsControl)
            && !email.Contains(' ')
            && EmailValidator.IsValid(email);
    }
}
