using URLForge.Data;
using URLForge.Models;
using URLForge.Security;

namespace URLForge.Services;

public interface IAuditLogService
{
    Task LogAsync(string eventType, int? userId = null, string? subject = null, string? detail = null, string? ipAddress = null);
}

public sealed class AuditLogService : IAuditLogService
{
    private readonly ApplicationDbContext _context;
    private readonly ITokenCrypto _tokenCrypto;
    private readonly ILogger<AuditLogService> _logger;

    public AuditLogService(
        ApplicationDbContext context,
        ITokenCrypto tokenCrypto,
        ILogger<AuditLogService> logger)
    {
        _context = context;
        _tokenCrypto = tokenCrypto;
        _logger = logger;
    }

    public async Task LogAsync(
        string eventType,
        int? userId = null,
        string? subject = null,
        string? detail = null,
        string? ipAddress = null)
    {
        var safeEvent = TokenCrypto.SanitizeForLog(eventType, 64);
        var safeSubject = string.IsNullOrWhiteSpace(subject) ? null : TokenCrypto.SanitizeForLog(subject, 128);
        var safeDetail = string.IsNullOrWhiteSpace(detail) ? null : TokenCrypto.SanitizeForLog(detail, 400);
        var ipHash = string.IsNullOrWhiteSpace(ipAddress) ? null : _tokenCrypto.ComputeVisitorHash(ipAddress);

        _logger.LogInformation(
            "SecurityEvent={EventType} UserId={UserId} Subject={Subject} Detail={Detail}",
            safeEvent,
            userId,
            safeSubject ?? "-",
            safeDetail ?? "-");

        try
        {
            _context.SecurityAuditLogs.Add(new SecurityAuditLog
            {
                UserId = userId,
                EventType = safeEvent,
                Subject = safeSubject,
                Detail = safeDetail,
                IpHash = ipHash,
                CreatedAt = DateTime.UtcNow
            });

            await _context.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to persist security audit log for {EventType}", safeEvent);
        }
    }
}
