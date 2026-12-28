using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using URLForge.Data;
using URLForge.Models;
using URLForge.Models.ViewModels;
using URLForge.Security;

namespace URLForge.Services;

public sealed record ApiKeyCreationResult(bool Success, string? PlaintextKey, ApiKeySummaryViewModel? Summary, string? ErrorMessage);

public interface IApiKeyService
{
    Task<ApiKeyCreationResult> CreateApiKeyAsync(int userId, string? description = null, int? expiresInDays = null, string? ipAddress = null);
    Task<User?> AuthenticateApiKeyAsync(string rawApiKey);
    Task<List<ApiKeySummaryViewModel>> GetUserApiKeysAsync(int userId);
    Task<bool> RevokeApiKeyAsync(int apiKeyId, int userId, string? ipAddress = null);
}

public sealed class ApiKeyService : IApiKeyService
{
    private readonly ApplicationDbContext _context;
    private readonly ITokenCrypto _tokenCrypto;
    private readonly IAuditLogService _auditLog;
    private readonly SecurityOptions _securityOptions;
    private readonly ILogger<ApiKeyService> _logger;

    public ApiKeyService(
        ApplicationDbContext context,
        ITokenCrypto tokenCrypto,
        IAuditLogService auditLog,
        IOptions<SecurityOptions> securityOptions,
        ILogger<ApiKeyService> logger)
    {
        _context = context;
        _tokenCrypto = tokenCrypto;
        _auditLog = auditLog;
        _securityOptions = securityOptions.Value;
        _logger = logger;
    }

    public async Task<ApiKeyCreationResult> CreateApiKeyAsync(
        int userId,
        string? description = null,
        int? expiresInDays = null,
        string? ipAddress = null)
    {
        var activeCount = await _context.ApiKeys.CountAsync(k =>
            k.UserId == userId &&
            k.IsActive &&
            (!k.ExpiresAt.HasValue || k.ExpiresAt > DateTime.UtcNow));

        var maxKeys = Math.Clamp(_securityOptions.MaxApiKeysPerUser, 1, 100);
        if (activeCount >= maxKeys)
        {
            return new ApiKeyCreationResult(false, null, null, $"Maximum of {maxKeys} active API keys reached. Revoke an unused key first.");
        }

        DateTime? expiresAt = null;
        if (expiresInDays.HasValue && expiresInDays.Value > 0)
        {
            expiresAt = DateTime.UtcNow.AddDays(Math.Clamp(expiresInDays.Value, 1, 3650));
        }

        var cleanDescription = string.IsNullOrWhiteSpace(description)
            ? null
            : TokenCrypto.SanitizeForLog(description, 200);

        GeneratedApiKey generated;
        var tries = 0;
        do
        {
            generated = _tokenCrypto.GenerateApiKey();
            tries++;
        } while (tries < 5 && await _context.ApiKeys.AnyAsync(a => a.KeyPrefix == generated.Prefix));

        var entity = new ApiKey
        {
            UserId = userId,
            KeyPrefix = generated.Prefix,
            KeyHash = generated.Hash,
            Description = cleanDescription,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = expiresAt,
            IsActive = true
        };

        try
        {
            _context.ApiKeys.Add(entity);
            await _context.SaveChangesAsync();

            await _auditLog.LogAsync(
                "apikey.created",
                userId,
                entity.KeyPrefix,
                expiresAt.HasValue ? $"Expires {expiresAt:yyyy-MM-dd}" : "No expiration",
                ipAddress);

            var summary = new ApiKeySummaryViewModel
            {
                Id = entity.Id,
                KeyPrefix = entity.KeyPrefix,
                Description = entity.Description,
                CreatedAt = entity.CreatedAt,
                ExpiresAt = entity.ExpiresAt,
                IsActive = entity.IsActive
            };

            return new ApiKeyCreationResult(true, generated.FullKey, summary, null);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating API key");
            return new ApiKeyCreationResult(false, null, null, "Could not create API key.");
        }
    }

    public async Task<User?> AuthenticateApiKeyAsync(string rawApiKey)
    {
        var prefix = _tokenCrypto.ExtractApiKeyPrefix(rawApiKey);
        if (prefix is null)
        {
            return null;
        }

        var keyEntity = await _context.ApiKeys
            .Include(a => a.User)
            .FirstOrDefaultAsync(a => a.KeyPrefix == prefix && a.IsActive);

        if (keyEntity is null)
        {
            return null;
        }

        if (keyEntity.ExpiresAt.HasValue && keyEntity.ExpiresAt.Value <= DateTime.UtcNow)
        {
            return null;
        }

        if (!_tokenCrypto.VerifyApiKeyHash(rawApiKey, keyEntity.KeyHash))
        {
            return null;
        }

        // Throttle LastUsedAt writes to prevent write amplification under heavy API load.
        var now = DateTime.UtcNow;
        if (!keyEntity.LastUsedAt.HasValue || (now - keyEntity.LastUsedAt.Value).TotalSeconds >= 60)
        {
            keyEntity.LastUsedAt = now;
            try
            {
                await _context.SaveChangesAsync();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not update API key LastUsedAt for {Prefix}", keyEntity.KeyPrefix);
            }
        }

        return keyEntity.User;
    }

    public async Task<List<ApiKeySummaryViewModel>> GetUserApiKeysAsync(int userId)
    {
        return await _context.ApiKeys
            .AsNoTracking()
            .Where(a => a.UserId == userId)
            .OrderByDescending(a => a.CreatedAt)
            .Select(a => new ApiKeySummaryViewModel
            {
                Id = a.Id,
                KeyPrefix = a.KeyPrefix,
                Description = a.Description,
                CreatedAt = a.CreatedAt,
                ExpiresAt = a.ExpiresAt,
                LastUsedAt = a.LastUsedAt,
                RevokedAt = a.RevokedAt,
                IsActive = a.IsActive
            })
            .ToListAsync();
    }

    public async Task<bool> RevokeApiKeyAsync(int apiKeyId, int userId, string? ipAddress = null)
    {
        var apiKey = await _context.ApiKeys
            .FirstOrDefaultAsync(a => a.Id == apiKeyId && a.UserId == userId && a.IsActive);

        if (apiKey is null)
        {
            return false;
        }

        apiKey.IsActive = false;
        apiKey.RevokedAt = DateTime.UtcNow;
        await _context.SaveChangesAsync();

        await _auditLog.LogAsync("apikey.revoked", userId, apiKey.KeyPrefix, null, ipAddress);
        return true;
    }
}
