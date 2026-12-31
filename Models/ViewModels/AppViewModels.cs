namespace URLForge.Models.ViewModels;

public sealed class CreateShortLinkResult
{
    public bool Success { get; init; }
    public ShortLink? ShortLink { get; init; }
    public string? ErrorMessage { get; init; }
    public int StatusCode { get; init; } = 200;

    public static CreateShortLinkResult Ok(ShortLink link) =>
        new() { Success = true, ShortLink = link, StatusCode = 201 };

    public static CreateShortLinkResult Fail(string error, int statusCode = 400) =>
        new() { Success = false, ErrorMessage = error, StatusCode = statusCode };
}

public sealed class ShortLinkSummaryViewModel
{
    public int Id { get; init; }
    public string ShortCode { get; init; } = string.Empty;
    public string OriginalUrl { get; init; } = string.Empty;
    public string? Title { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public bool IsActive { get; init; }
    public bool HasAnalytics { get; init; }
    public bool IsPasswordProtected { get; init; }
    public int ClickCount { get; init; }
    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value <= DateTime.UtcNow;
}

public sealed class DashboardViewModel
{
    public string BaseUrl { get; init; } = string.Empty;
    public string? SearchQuery { get; init; }
    public int TotalLinks { get; init; }
    public int ActiveLinks { get; init; }
    public int TotalClicks { get; init; }
    public int ProtectedLinks { get; init; }
    public List<ShortLinkSummaryViewModel> Links { get; init; } = new();
}

public sealed class BreakdownItem
{
    public string Label { get; init; } = string.Empty;
    public int Count { get; init; }
    public double Percentage { get; init; }
}

public sealed class ClicksByDateItem
{
    public DateTime Date { get; init; }
    public int Count { get; init; }
}

public sealed class RecentClickItem
{
    public DateTime ClickedAt { get; init; }
    public string MaskedIp { get; init; } = "Unknown";
    public string Browser { get; init; } = "Unknown";
    public string OperatingSystem { get; init; } = "Unknown";
    public string DeviceType { get; init; } = "Unknown";
    public string? RefererHost { get; init; }
}

public sealed class LinkAnalyticsViewModel
{
    public int LinkId { get; init; }
    public string ShortCode { get; init; } = string.Empty;
    public string OriginalUrl { get; init; } = string.Empty;
    public string? Title { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public bool IsActive { get; init; }
    public bool IsPasswordProtected { get; init; }
    public int TotalClicks { get; init; }
    public int UniqueVisitors { get; init; }
    public int ClicksLast7Days { get; init; }
    public int TopReferrersCount { get; init; }
    public List<ClicksByDateItem> ClicksByDate { get; init; } = new();
    public List<BreakdownItem> Browsers { get; init; } = new();
    public List<BreakdownItem> Devices { get; init; } = new();
    public List<BreakdownItem> OperatingSystems { get; init; } = new();
    public List<BreakdownItem> Referrers { get; init; } = new();
    public List<RecentClickItem> RecentClicks { get; init; } = new();
}

public sealed class ApiKeySummaryViewModel
{
    public int Id { get; init; }
    public string KeyPrefix { get; init; } = string.Empty;
    public string? Description { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public DateTime? LastUsedAt { get; init; }
    public DateTime? RevokedAt { get; init; }
    public bool IsActive { get; init; }
    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value <= DateTime.UtcNow;
}

public sealed class AdminAuditItem
{
    public long Id { get; init; }
    public string EventType { get; init; } = string.Empty;
    public string? ActorUsername { get; init; }
    public string? Subject { get; init; }
    public string? Detail { get; init; }
    public DateTime CreatedAt { get; init; }
}

public sealed class AdminStatsViewModel
{
    public int TotalUsers { get; init; }
    public int AdminUsers { get; init; }
    public int TotalLinks { get; init; }
    public int ActiveLinks { get; init; }
    public int TotalClicks { get; init; }
    public int ActiveApiKeys { get; init; }
    public int ProtectedLinks { get; init; }
    public List<AdminAuditItem> RecentAuditLogs { get; init; } = new();
}

public sealed class AdminUserSummary
{
    public int Id { get; init; }
    public string Username { get; init; } = string.Empty;
    public string Email { get; init; } = string.Empty;
    public bool IsAdmin { get; init; }
    public int LinkCount { get; init; }
    public int ActiveApiKeyCount { get; init; }
    public int FailedLoginAttempts { get; init; }
    public DateTime? LockoutEndUtc { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime? LastLoginAt { get; init; }
    public bool IsLockedOut => LockoutEndUtc.HasValue && LockoutEndUtc.Value > DateTime.UtcNow;
}

public sealed class AdminLinkSummary
{
    public int Id { get; init; }
    public string ShortCode { get; init; } = string.Empty;
    public string OriginalUrl { get; init; } = string.Empty;
    public string? Title { get; init; }
    public string? OwnerUsername { get; init; }
    public bool OwnerIsAdmin { get; init; }
    public bool HasAnalytics { get; init; }
    public bool IsPasswordProtected { get; init; }
    public bool IsActive { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public int ClickCount { get; init; }
    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value <= DateTime.UtcNow;
}

public sealed class UnlockLinkViewModel
{
    public string ShortCode { get; init; } = string.Empty;
    public string? Title { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed class UnavailableLinkViewModel
{
    public string ShortCode { get; init; } = string.Empty;
    public string ReasonTitle { get; init; } = "Link unavailable";
    public string ReasonDetail { get; init; } = "This short link could not be found or is no longer active.";
}

public sealed class ErrorViewModel
{
    public int StatusCode { get; init; } = 500;
    public string Title { get; init; } = "Something went wrong";
    public string Message { get; init; } = "An unexpected error occurred while processing your request.";
    public string? RequestId { get; init; }
}

public sealed record AuthResult(bool Success, User? User, string? ErrorMessage, bool IsLockedOut = false);

public sealed class VerifyOtpViewModel
{
    public string Purpose { get; init; } = string.Empty;
    public string MaskedEmail { get; init; } = string.Empty;
    public string Heading { get; init; } = "Enter verification code";
    public string Subheading { get; init; } = "We sent a 6-digit code to your email address.";
    public string SubmitLabel { get; init; } = "Verify code";
    public string PostAction { get; init; } = "/Account/VerifyOtp";
    public int ExpiryMinutes { get; init; } = 10;
    public int CooldownSecondsRemaining { get; init; }
    public string? ErrorMessage { get; init; }
    public string? StatusMessage { get; init; }
    public bool RequireNewPassword { get; init; }
}
