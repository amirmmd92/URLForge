using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using URLForge.Data;
using URLForge.Models;
using URLForge.Models.ViewModels;
using URLForge.Security;

namespace URLForge.Services;

public interface IUrlShortenerService
{
    Task<CreateShortLinkResult> CreateShortLinkAsync(
        string originalUrl,
        int? userId = null,
        string? customCode = null,
        string? title = null,
        DateTime? expiresAtUtc = null,
        string? linkPassword = null);

    Task<ShortLink?> GetShortLinkByCodeAsync(string shortCode);
    Task RecordClickAsync(ShortLink shortLink, string? ipAddress, string? userAgent, string? referer);
    Task<DashboardViewModel> GetUserDashboardAsync(int userId, string baseUrl, string? searchQuery = null);
    Task<bool> DeleteLinkAsync(int linkId, int userId);
    Task<bool> ToggleLinkActiveAsync(int linkId, int userId);
    Task<List<AdminLinkSummary>> GetAdminLinksAsync(string? searchQuery = null);
    Task<bool> SetLinkActiveAdminAsync(int linkId, bool isActive, int actorUserId, string? ipAddress = null);
    Task<bool> HardDeleteLinkAdminAsync(int linkId, int actorUserId, string? ipAddress = null);
}

public sealed class UrlShortenerService : IUrlShortenerService
{
    private readonly ApplicationDbContext _context;
    private readonly ITokenCrypto _tokenCrypto;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IFieldEncryptionService _encryptionService;
    private readonly IAuditLogService _auditLog;
    private readonly SecurityOptions _securityOptions;
    private readonly ILogger<UrlShortenerService> _logger;

    public UrlShortenerService(
        ApplicationDbContext context,
        ITokenCrypto tokenCrypto,
        IPasswordHasher passwordHasher,
        IFieldEncryptionService encryptionService,
        IAuditLogService auditLog,
        IOptions<SecurityOptions> securityOptions,
        ILogger<UrlShortenerService> logger)
    {
        _context = context;
        _tokenCrypto = tokenCrypto;
        _passwordHasher = passwordHasher;
        _encryptionService = encryptionService;
        _auditLog = auditLog;
        _securityOptions = securityOptions.Value;
        _logger = logger;
    }

    public async Task<CreateShortLinkResult> CreateShortLinkAsync(
        string originalUrl,
        int? userId = null,
        string? customCode = null,
        string? title = null,
        DateTime? expiresAtUtc = null,
        string? linkPassword = null)
    {
        var (urlValid, normalizedUrl, urlError) = UrlSafetyValidator.ValidateDestinationUrl(
            originalUrl,
            _securityOptions.BlockPrivateNetworkTargets);

        if (!urlValid || normalizedUrl is null)
        {
            return CreateShortLinkResult.Fail(urlError ?? "Invalid URL.");
        }

        var (codeValid, normalizedCustomCode, codeError) = UrlSafetyValidator.ValidateCustomCode(customCode);
        if (!codeValid)
        {
            return CreateShortLinkResult.Fail(codeError ?? "Invalid custom slug.");
        }

        string? cleanTitle = null;
        if (!string.IsNullOrWhiteSpace(title))
        {
            cleanTitle = TokenCrypto.SanitizeForLog(title, 120);
        }

        if (expiresAtUtc.HasValue)
        {
            var utcExpiry = expiresAtUtc.Value.Kind == DateTimeKind.Utc
                ? expiresAtUtc.Value
                : DateTime.SpecifyKind(expiresAtUtc.Value, DateTimeKind.Utc);

            if (utcExpiry <= DateTime.UtcNow.AddMinutes(1))
            {
                return CreateShortLinkResult.Fail("Expiration date must be in the future.");
            }

            if (utcExpiry > DateTime.UtcNow.AddYears(10))
            {
                return CreateShortLinkResult.Fail("Expiration date cannot be more than 10 years ahead.");
            }

            expiresAtUtc = utcExpiry;
        }

        string? passwordHash = null;
        if (!string.IsNullOrEmpty(linkPassword))
        {
            if (linkPassword.Length < 4 || linkPassword.Length > PasswordHasher.MaxPasswordLength)
            {
                return CreateShortLinkResult.Fail($"Link password must be between 4 and {PasswordHasher.MaxPasswordLength} characters.");
            }

            passwordHash = _passwordHasher.HashPassword(linkPassword);
        }

        string shortCode;
        if (normalizedCustomCode is not null)
        {
            var exists = await _context.ShortLinks.AnyAsync(s => s.ShortCode == normalizedCustomCode);
            if (exists)
            {
                return CreateShortLinkResult.Fail("That custom slug is already taken. Try another one.", statusCode: 409);
            }

            shortCode = normalizedCustomCode;
        }
        else
        {
            shortCode = await GenerateUniqueShortCodeAsync();
        }

        var shortLink = new ShortLink
        {
            ShortCode = shortCode,
            OriginalUrl = normalizedUrl,
            Title = cleanTitle,
            PasswordHash = passwordHash,
            UserId = userId,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = expiresAtUtc,
            IsActive = true
        };

        try
        {
            _context.ShortLinks.Add(shortLink);
            await _context.SaveChangesAsync();
            return CreateShortLinkResult.Ok(shortLink);
        }
        catch (DbUpdateException ex)
        {
            _logger.LogWarning(ex, "Short code collision while saving link");
            return CreateShortLinkResult.Fail("That slug is already taken. Please try again.", statusCode: 409);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating short link");
            return CreateShortLinkResult.Fail("Unable to save short link right now.", statusCode: 500);
        }
    }

    public async Task<ShortLink?> GetShortLinkByCodeAsync(string shortCode)
    {
        if (string.IsNullOrWhiteSpace(shortCode) || shortCode.Length > UrlSafetyValidator.MaxCustomCodeLength)
        {
            return null;
        }

        return await _context.ShortLinks
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.ShortCode == shortCode);
    }

    public async Task RecordClickAsync(ShortLink shortLink, string? ipAddress, string? userAgent, string? referer)
    {
        if (!shortLink.HasAnalytics)
        {
            return;
        }

        try
        {
            var parsedUa = UserAgentParser.Parse(userAgent);
            var safeUa = string.IsNullOrWhiteSpace(userAgent) ? null : TokenCrypto.SanitizeForLog(userAgent, 500);
            var refererHost = UrlSafetyValidator.ExtractSafeRefererHost(referer);

            var click = new ClickAnalytics
            {
                ShortLinkId = shortLink.Id,
                VisitorHash = _tokenCrypto.ComputeVisitorHash(ipAddress),
                MaskedIp = _tokenCrypto.MaskIpAddress(ipAddress),
                EncryptedIp = _securityOptions.StoreEncryptedIp && !string.IsNullOrWhiteSpace(ipAddress)
                    ? _encryptionService.Encrypt(ipAddress.Trim(), $"click-ip:{shortLink.Id}")
                    : null,
                UserAgent = safeUa,
                Browser = parsedUa.Browser,
                OperatingSystem = parsedUa.OperatingSystem,
                DeviceType = parsedUa.DeviceType,
                RefererHost = refererHost,
                ClickedAt = DateTime.UtcNow
            };

            _context.ClickAnalytics.Add(click);
            await _context.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to record click analytics for link {LinkId}", shortLink.Id);
        }
    }

    public async Task<DashboardViewModel> GetUserDashboardAsync(int userId, string baseUrl, string? searchQuery = null)
    {
        var baseQuery = _context.ShortLinks
            .AsNoTracking()
            .Where(s => s.UserId == userId);

        var totalLinks = await baseQuery.CountAsync();
        var activeLinks = await baseQuery.CountAsync(s => s.IsActive && (!s.ExpiresAt.HasValue || s.ExpiresAt > DateTime.UtcNow));
        var protectedLinks = await baseQuery.CountAsync(s => s.PasswordHash != null);
        var totalClicks = await _context.ClickAnalytics.CountAsync(c => c.ShortLink.UserId == userId);

        var filteredQuery = baseQuery;
        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            var term = searchQuery.Trim();
            filteredQuery = filteredQuery.Where(s =>
                s.ShortCode.Contains(term) ||
                s.OriginalUrl.Contains(term) ||
                (s.Title != null && s.Title.Contains(term)));
        }

        var links = await filteredQuery
            .OrderByDescending(s => s.CreatedAt)
            .Select(s => new ShortLinkSummaryViewModel
            {
                Id = s.Id,
                ShortCode = s.ShortCode,
                OriginalUrl = s.OriginalUrl,
                Title = s.Title,
                CreatedAt = s.CreatedAt,
                ExpiresAt = s.ExpiresAt,
                IsActive = s.IsActive,
                HasAnalytics = s.UserId.HasValue,
                IsPasswordProtected = s.PasswordHash != null,
                ClickCount = s.ClickAnalytics.Count
            })
            .ToListAsync();

        return new DashboardViewModel
        {
            BaseUrl = baseUrl,
            SearchQuery = searchQuery,
            TotalLinks = totalLinks,
            ActiveLinks = activeLinks,
            TotalClicks = totalClicks,
            ProtectedLinks = protectedLinks,
            Links = links
        };
    }

    public async Task<bool> DeleteLinkAsync(int linkId, int userId)
    {
        var link = await _context.ShortLinks.FirstOrDefaultAsync(s => s.Id == linkId && s.UserId == userId);
        if (link is null)
        {
            return false;
        }

        _context.ShortLinks.Remove(link);
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("link.deleted", userId, link.ShortCode, $"LinkId={linkId}");
        return true;
    }

    public async Task<bool> ToggleLinkActiveAsync(int linkId, int userId)
    {
        var link = await _context.ShortLinks.FirstOrDefaultAsync(s => s.Id == linkId && s.UserId == userId);
        if (link is null)
        {
            return false;
        }

        link.IsActive = !link.IsActive;
        await _context.SaveChangesAsync();
        return true;
    }

    public async Task<List<AdminLinkSummary>> GetAdminLinksAsync(string? searchQuery = null)
    {
        var query = _context.ShortLinks.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            var term = searchQuery.Trim();
            query = query.Where(s =>
                s.ShortCode.Contains(term) ||
                s.OriginalUrl.Contains(term) ||
                (s.User != null && s.User.Username.Contains(term)));
        }

        return await query
            .OrderByDescending(s => s.CreatedAt)
            .Select(s => new AdminLinkSummary
            {
                Id = s.Id,
                ShortCode = s.ShortCode,
                OriginalUrl = s.OriginalUrl,
                Title = s.Title,
                OwnerUsername = s.User != null ? s.User.Username : null,
                OwnerIsAdmin = s.User != null && s.User.IsAdmin,
                HasAnalytics = s.UserId.HasValue,
                IsPasswordProtected = s.PasswordHash != null,
                IsActive = s.IsActive,
                CreatedAt = s.CreatedAt,
                ExpiresAt = s.ExpiresAt,
                ClickCount = s.ClickAnalytics.Count
            })
            .ToListAsync();
    }

    public async Task<bool> SetLinkActiveAdminAsync(int linkId, bool isActive, int actorUserId, string? ipAddress = null)
    {
        var link = await _context.ShortLinks.FirstOrDefaultAsync(s => s.Id == linkId);
        if (link is null)
        {
            return false;
        }

        link.IsActive = isActive;
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync(
            isActive ? "admin.link.restored" : "admin.link.disabled",
            actorUserId,
            link.ShortCode,
            $"LinkId={linkId}",
            ipAddress);
        return true;
    }

    public async Task<bool> HardDeleteLinkAdminAsync(int linkId, int actorUserId, string? ipAddress = null)
    {
        var link = await _context.ShortLinks.FirstOrDefaultAsync(s => s.Id == linkId);
        if (link is null)
        {
            return false;
        }

        var shortCode = link.ShortCode;
        _context.ShortLinks.Remove(link);
        await _context.SaveChangesAsync();
        await _auditLog.LogAsync("admin.link.deleted", actorUserId, shortCode, $"LinkId={linkId}", ipAddress);
        return true;
    }

    private async Task<string> GenerateUniqueShortCodeAsync()
    {
        const int maxAttempts = 12;
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            var length = attempt < 6 ? 7 : 8;
            var candidate = _tokenCrypto.GenerateShortCode(length);
            var exists = await _context.ShortLinks.AnyAsync(s => s.ShortCode == candidate);
            if (!exists)
            {
                return candidate;
            }
        }

        return _tokenCrypto.GenerateShortCode(10);
    }
}
