using System.Text;
using Microsoft.EntityFrameworkCore;
using URLForge.Data;
using URLForge.Models.ViewModels;
using URLForge.Security;

namespace URLForge.Services;

public interface IAnalyticsService
{
    Task<LinkAnalyticsViewModel?> GetLinkAnalyticsAsync(int linkId, int userId, int days = 14);
    Task<string?> ExportLinkAnalyticsCsvAsync(int linkId, int userId);
}

public sealed class AnalyticsService : IAnalyticsService
{
    private readonly ApplicationDbContext _context;

    public AnalyticsService(ApplicationDbContext context)
    {
        _context = context;
    }

    public async Task<LinkAnalyticsViewModel?> GetLinkAnalyticsAsync(int linkId, int userId, int days = 14)
    {
        days = Math.Clamp(days, 7, 90);

        var link = await _context.ShortLinks
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == linkId && s.UserId == userId);

        if (link is null || !link.HasAnalytics)
        {
            return null;
        }

        var clicksQuery = _context.ClickAnalytics
            .AsNoTracking()
            .Where(c => c.ShortLinkId == linkId);

        var totalClicks = await clicksQuery.CountAsync();
        var uniqueVisitors = await clicksQuery.Select(c => c.VisitorHash).Distinct().CountAsync();
        var since7 = DateTime.UtcNow.AddDays(-7);
        var clicksLast7 = await clicksQuery.CountAsync(c => c.ClickedAt >= since7);

        var startDate = DateTime.UtcNow.Date.AddDays(-(days - 1));
        var dailyRows = await clicksQuery
            .Where(c => c.ClickedAt >= startDate)
            .GroupBy(c => c.ClickedAt.Date)
            .Select(g => new { Date = g.Key, Count = g.Count() })
            .ToListAsync();

        var dailyMap = dailyRows.ToDictionary(r => r.Date, r => r.Count);
        var clicksByDate = new List<ClicksByDateItem>(days);
        for (var i = 0; i < days; i++)
        {
            var date = startDate.AddDays(i);
            clicksByDate.Add(new ClicksByDateItem
            {
                Date = date,
                Count = dailyMap.TryGetValue(date, out var count) ? count : 0
            });
        }

        var browserRows = await clicksQuery
            .GroupBy(c => c.Browser ?? "Unknown")
            .Select(g => new { Label = g.Key, Count = g.Count() })
            .OrderByDescending(g => g.Count)
            .Take(6)
            .ToListAsync();

        var deviceRows = await clicksQuery
            .GroupBy(c => c.DeviceType ?? "Unknown")
            .Select(g => new { Label = g.Key, Count = g.Count() })
            .OrderByDescending(g => g.Count)
            .Take(6)
            .ToListAsync();

        var osRows = await clicksQuery
            .GroupBy(c => c.OperatingSystem ?? "Unknown")
            .Select(g => new { Label = g.Key, Count = g.Count() })
            .OrderByDescending(g => g.Count)
            .Take(6)
            .ToListAsync();

        var referrerRows = await clicksQuery
            .GroupBy(c => c.RefererHost ?? "Direct")
            .Select(g => new { Label = g.Key, Count = g.Count() })
            .OrderByDescending(g => g.Count)
            .Take(6)
            .ToListAsync();

        var recentClicks = await clicksQuery
            .OrderByDescending(c => c.ClickedAt)
            .Take(50)
            .Select(c => new RecentClickItem
            {
                ClickedAt = c.ClickedAt,
                MaskedIp = c.MaskedIp ?? "Unknown",
                Browser = c.Browser ?? "Unknown",
                OperatingSystem = c.OperatingSystem ?? "Unknown",
                DeviceType = c.DeviceType ?? "Unknown",
                RefererHost = c.RefererHost
            })
            .ToListAsync();

        return new LinkAnalyticsViewModel
        {
            LinkId = link.Id,
            ShortCode = link.ShortCode,
            OriginalUrl = link.OriginalUrl,
            Title = link.Title,
            CreatedAt = link.CreatedAt,
            ExpiresAt = link.ExpiresAt,
            IsActive = link.IsActive,
            IsPasswordProtected = link.IsPasswordProtected,
            TotalClicks = totalClicks,
            UniqueVisitors = uniqueVisitors,
            ClicksLast7Days = clicksLast7,
            TopReferrersCount = referrerRows.Count(r => r.Label != "Direct"),
            ClicksByDate = clicksByDate,
            Browsers = ToBreakdown(browserRows.Select(r => (r.Label, r.Count)), totalClicks),
            Devices = ToBreakdown(deviceRows.Select(r => (r.Label, r.Count)), totalClicks),
            OperatingSystems = ToBreakdown(osRows.Select(r => (r.Label, r.Count)), totalClicks),
            Referrers = ToBreakdown(referrerRows.Select(r => (r.Label, r.Count)), totalClicks),
            RecentClicks = recentClicks
        };
    }

    public async Task<string?> ExportLinkAnalyticsCsvAsync(int linkId, int userId)
    {
        var link = await _context.ShortLinks
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == linkId && s.UserId == userId);

        if (link is null || !link.HasAnalytics)
        {
            return null;
        }

        var rows = await _context.ClickAnalytics
            .AsNoTracking()
            .Where(c => c.ShortLinkId == linkId)
            .OrderByDescending(c => c.ClickedAt)
            .Take(5000)
            .Select(c => new
            {
                c.ClickedAt,
                c.MaskedIp,
                c.Browser,
                c.OperatingSystem,
                c.DeviceType,
                c.RefererHost
            })
            .ToListAsync();

        var sb = new StringBuilder();
        sb.AppendLine("ClickedAtUtc,MaskedIp,Browser,OperatingSystem,DeviceType,ReferrerHost");

        foreach (var row in rows)
        {
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.ClickedAt.ToString("O"))).Append(',');
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.MaskedIp ?? "Unknown")).Append(',');
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.Browser ?? "Unknown")).Append(',');
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.OperatingSystem ?? "Unknown")).Append(',');
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.DeviceType ?? "Unknown")).Append(',');
            sb.Append(UrlSafetyValidator.SanitizeCsvCell(row.RefererHost ?? "Direct"));
            sb.AppendLine();
        }

        return sb.ToString();
    }

    private static List<BreakdownItem> ToBreakdown(IEnumerable<(string Label, int Count)> rows, int total)
    {
        return rows.Select(r => new BreakdownItem
        {
            Label = r.Label,
            Count = r.Count,
            Percentage = total > 0 ? Math.Round(r.Count * 100.0 / total, 1) : 0
        }).ToList();
    }
}
