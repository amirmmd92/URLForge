using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using URLForge.Data;
using URLForge.Models;
using URLForge.Security;

namespace URLForge.Services;

public sealed record OtpIssueResult(bool Success, string? ErrorMessage = null, int CooldownSecondsRemaining = 0, bool RateLimited = false);
public sealed record OtpVerifyResult(bool Success, string? ErrorMessage = null, bool CodeExhausted = false);
public sealed record OtpPendingChallenge(int UserId, string Purpose, bool RememberMe, string? ReturnUrl, DateTime ExpiresUtc);

public interface IOtpService
{
    Task<OtpIssueResult> IssueAndSendAsync(User user, string purpose, string? ipAddress = null, CancellationToken cancellationToken = default);
    Task<OtpVerifyResult> VerifyAsync(int userId, string purpose, string rawCode, string? ipAddress = null);
    Task<int> GetCooldownSecondsRemainingAsync(int userId, string purpose);
    string ProtectChallenge(OtpPendingChallenge challenge);
    OtpPendingChallenge? UnprotectChallenge(string? protectedValue);
    string GenerateOtpCode();
    string ComputeOtpHash(int userId, string purpose, string code);
}

public sealed class OtpService : IOtpService
{
    private const string ChallengePurposeAad = "cum2:otp-challenge:v1";

    private readonly ApplicationDbContext _context;
    private readonly IKeyRing _keyRing;
    private readonly IFieldEncryptionService _encryption;
    private readonly IEmailSender _emailSender;
    private readonly IAuditLogService _auditLog;
    private readonly EmailOptions _emailOptions;

    public OtpService(
        ApplicationDbContext context,
        IKeyRing keyRing,
        IFieldEncryptionService encryption,
        IEmailSender emailSender,
        IAuditLogService auditLog,
        IOptions<EmailOptions> emailOptions)
    {
        _context = context;
        _keyRing = keyRing;
        _encryption = encryption;
        _emailSender = emailSender;
        _auditLog = auditLog;
        _emailOptions = emailOptions.Value;
    }

    public string GenerateOtpCode()
    {
        return RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
    }

    public string ComputeOtpHash(int userId, string purpose, string code)
    {
        var payload = Encoding.UTF8.GetBytes($"{userId}:{purpose}:{code}");
        var mac = HMACSHA256.HashData(_keyRing.OtpPepper, payload);
        return Convert.ToHexStringLower(mac);
    }

    public async Task<int> GetCooldownSecondsRemainingAsync(int userId, string purpose)
    {
        var cooldown = Math.Clamp(_emailOptions.ResendCooldownSeconds, 15, 300);
        var lastCreated = await _context.EmailOtpCodes
            .AsNoTracking()
            .Where(o => o.UserId == userId && o.Purpose == purpose)
            .OrderByDescending(o => o.CreatedAt)
            .Select(o => (DateTime?)o.CreatedAt)
            .FirstOrDefaultAsync();

        if (!lastCreated.HasValue)
        {
            return 0;
        }

        var elapsed = (DateTime.UtcNow - lastCreated.Value).TotalSeconds;
        var remaining = cooldown - elapsed;
        return remaining > 0 ? (int)Math.Ceiling(remaining) : 0;
    }

    public async Task<OtpIssueResult> IssueAndSendAsync(
        User user,
        string purpose,
        string? ipAddress = null,
        CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var cooldown = Math.Clamp(_emailOptions.ResendCooldownSeconds, 15, 300);
        var maxPerHour = Math.Clamp(_emailOptions.MaxOtpPerHour, 2, 20);
        var expiryMinutes = Math.Clamp(_emailOptions.OtpExpiryMinutes, 3, 30);

        var recentCodes = await _context.EmailOtpCodes
            .Where(o => o.UserId == user.Id && o.Purpose == purpose && o.CreatedAt >= now.AddHours(-1))
            .OrderByDescending(o => o.CreatedAt)
            .ToListAsync(cancellationToken);

        var latest = recentCodes.FirstOrDefault();
        if (latest is not null)
        {
            var remaining = cooldown - (now - latest.CreatedAt).TotalSeconds;
            if (remaining > 0)
            {
                return new OtpIssueResult(
                    false,
                    $"Please wait {(int)Math.Ceiling(remaining)} second(s) before requesting another code.",
                    CooldownSecondsRemaining: (int)Math.Ceiling(remaining),
                    RateLimited: true);
            }
        }

        if (recentCodes.Count >= maxPerHour)
        {
            await _auditLog.LogAsync("otp.rate_limited", user.Id, purpose, "Hourly limit reached", ipAddress);
            return new OtpIssueResult(
                false,
                "Too many verification codes requested this hour. Please try again later.",
                CooldownSecondsRemaining: 60,
                RateLimited: true);
        }

        // Invalidate any previously active codes for the same user + purpose.
        foreach (var existing in recentCodes.Where(o => o.ConsumedAt == null))
        {
            existing.ConsumedAt = now;
        }

        var rawCode = GenerateOtpCode();
        var ipHash = string.IsNullOrWhiteSpace(ipAddress)
            ? null
            : Convert.ToHexStringLower(HMACSHA256.HashData(_keyRing.VisitorHashPepper, Encoding.UTF8.GetBytes(ipAddress.Trim())));

        var entity = new EmailOtpCode
        {
            UserId = user.Id,
            Purpose = purpose,
            CodeHash = ComputeOtpHash(user.Id, purpose, rawCode),
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(expiryMinutes),
            AttemptCount = 0,
            RequestIpHash = ipHash
        };

        _context.EmailOtpCodes.Add(entity);
        await _context.SaveChangesAsync(cancellationToken);

        var sent = await _emailSender.SendOtpEmailAsync(user.Email, user.Username, rawCode, purpose, expiryMinutes, cancellationToken);
        if (!sent)
        {
            entity.ConsumedAt = DateTime.UtcNow;
            await _context.SaveChangesAsync(cancellationToken);
            await _auditLog.LogAsync("otp.delivery_failed", user.Id, purpose, MaskEmail(user.Email), ipAddress);
            return new OtpIssueResult(false, "Unable to send verification email right now. Verify SMTP settings or try again later.");
        }

        await _auditLog.LogAsync("otp.sent", user.Id, purpose, MaskEmail(user.Email), ipAddress);
        return new OtpIssueResult(true, CooldownSecondsRemaining: cooldown);
    }

    public async Task<OtpVerifyResult> VerifyAsync(int userId, string purpose, string rawCode, string? ipAddress = null)
    {
        var code = (rawCode ?? string.Empty).Trim();
        if (code.Length != 6 || !code.All(char.IsAsciiDigit))
        {
            return new OtpVerifyResult(false, "Enter the 6-digit numeric verification code.");
        }

        var now = DateTime.UtcNow;
        var maxAttempts = Math.Clamp(_emailOptions.MaxVerifyAttempts, 3, 10);

        var activeCode = await _context.EmailOtpCodes
            .Where(o => o.UserId == userId && o.Purpose == purpose && o.ConsumedAt == null)
            .OrderByDescending(o => o.CreatedAt)
            .FirstOrDefaultAsync();

        if (activeCode is null)
        {
            return new OtpVerifyResult(false, "No active code found. Request a new verification code.", CodeExhausted: true);
        }

        if (activeCode.ExpiresAt <= now)
        {
            activeCode.ConsumedAt = now;
            await _context.SaveChangesAsync();
            await _auditLog.LogAsync("otp.expired", userId, purpose, null, ipAddress);
            return new OtpVerifyResult(false, "That code has expired. Request a new verification code.", CodeExhausted: true);
        }

        if (activeCode.AttemptCount >= maxAttempts)
        {
            activeCode.ConsumedAt = now;
            await _context.SaveChangesAsync();
            return new OtpVerifyResult(false, "Too many incorrect attempts. Request a new verification code.", CodeExhausted: true);
        }

        var candidateHash = ComputeOtpHash(userId, purpose, code);
        var valid = TokenCrypto.ConstantTimeEquals(candidateHash, activeCode.CodeHash);

        if (!valid)
        {
            activeCode.AttemptCount++;
            var exhausted = activeCode.AttemptCount >= maxAttempts;
            if (exhausted)
            {
                activeCode.ConsumedAt = now;
            }

            await _context.SaveChangesAsync();
            await _auditLog.LogAsync(
                exhausted ? "otp.exhausted" : "otp.invalid",
                userId,
                purpose,
                $"Attempt {activeCode.AttemptCount}/{maxAttempts}",
                ipAddress);

            return exhausted
                ? new OtpVerifyResult(false, "Too many incorrect attempts. This code has been invalidated—request a new one.", CodeExhausted: true)
                : new OtpVerifyResult(false, $"Invalid code. {maxAttempts - activeCode.AttemptCount} attempt(s) remaining.");
        }

        activeCode.ConsumedAt = now;
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("otp.verified", userId, purpose, null, ipAddress);
        return new OtpVerifyResult(true);
    }

    public string ProtectChallenge(OtpPendingChallenge challenge)
    {
        var json = JsonSerializer.Serialize(challenge);
        return _encryption.Encrypt(json, ChallengePurposeAad);
    }

    public OtpPendingChallenge? UnprotectChallenge(string? protectedValue)
    {
        if (string.IsNullOrWhiteSpace(protectedValue))
        {
            return null;
        }

        var json = _encryption.Decrypt(protectedValue, ChallengePurposeAad);
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            var challenge = JsonSerializer.Deserialize<OtpPendingChallenge>(json);
            if (challenge is null || challenge.ExpiresUtc <= DateTime.UtcNow || challenge.UserId <= 0)
            {
                return null;
            }

            return challenge;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static string MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return "***";
        }

        var at = email.IndexOf('@');
        if (at <= 0 || at == email.Length - 1)
        {
            return "***";
        }

        var local = email[..at];
        var domain = email[(at + 1)..];
        var visible = local.Length switch
        {
            <= 2 => local[..1],
            <= 4 => local[..2],
            _ => local[..2]
        };

        return $"{visible}***@{domain}";
    }
}
