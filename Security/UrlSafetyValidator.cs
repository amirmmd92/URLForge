using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;

namespace URLForge.Security;

public static partial class UrlSafetyValidator
{
    public const int MaxUrlLength = 2048;
    public const int MinCustomCodeLength = 3;
    public const int MaxCustomCodeLength = 32;

    private static readonly HashSet<string> ReservedCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "admin", "api", "account", "home", "login", "logout", "register", "signin", "signup",
        "dashboard", "analytics", "apikeys", "api-keys", "security", "settings", "profile",
        "error", "static", "css", "js", "img", "images", "assets", "lib", "fonts", "r",
        "health", "healthz", "ready", "readyz", "metrics", "swagger", "openapi", "robots",
        "sitemap", "favicon", "well-known", "robots.txt", "sitemap.xml", "og-image", "manifest", "site.webmanifest"
    };

    [GeneratedRegex(@"^[a-zA-Z0-9]([a-zA-Z0-9_-]*[a-zA-Z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex CustomCodeRegex();

    public static (bool IsValid, string? NormalizedUrl, string? ErrorMessage) ValidateDestinationUrl(
        string? rawUrl,
        bool blockPrivateNetworkTargets = false)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return (false, null, "URL is required.");
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > MaxUrlLength)
        {
            return (false, null, $"URL must not exceed {MaxUrlLength} characters.");
        }

        if (trimmed.Any(char.IsControl))
        {
            return (false, null, "URL contains invalid control characters.");
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return (false, null, "Enter a valid absolute URL starting with https:// or http://.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return (false, null, "Only http:// and https:// URLs are allowed.");
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            return (false, null, "URL must include a valid host name.");
        }

        // Prevent userinfo phishing (e.g. https://trusted.com@evil.example)
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return (false, null, "URLs containing embedded credentials are not allowed.");
        }

        if (blockPrivateNetworkTargets && IsPrivateOrLoopbackHost(uri.Host))
        {
            return (false, null, "Local or private network destination URLs are disabled on this instance.");
        }

        return (true, uri.AbsoluteUri, null);
    }

    public static bool IsSafeRedirectUrl(string? url)
    {
        var (isValid, _, _) = ValidateDestinationUrl(url, blockPrivateNetworkTargets: false);
        return isValid;
    }

    public static (bool IsValid, string? NormalizedCode, string? ErrorMessage) ValidateCustomCode(string? rawCode)
    {
        if (string.IsNullOrWhiteSpace(rawCode))
        {
            return (true, null, null);
        }

        var code = rawCode.Trim();
        if (code.Length < MinCustomCodeLength || code.Length > MaxCustomCodeLength)
        {
            return (false, null, $"Custom slug must be between {MinCustomCodeLength} and {MaxCustomCodeLength} characters.");
        }

        if (!CustomCodeRegex().IsMatch(code))
        {
            return (false, null, "Use only letters, numbers, hyphens, and underscores (no leading/trailing symbol).");
        }

        if (ReservedCodes.Contains(code))
        {
            return (false, null, "That slug is reserved. Please choose another one.");
        }

        return (true, code, null);
    }

    public static string? ExtractSafeRefererHost(string? referer)
    {
        if (string.IsNullOrWhiteSpace(referer))
        {
            return null;
        }

        if (referer.Length > 500 || referer.Any(char.IsControl))
        {
            return null;
        }

        if (!Uri.TryCreate(referer, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return uri.Host.Length > 200 ? uri.Host[..200] : uri.Host;
    }

    public static string ResolveSafeBaseUrl(IConfiguration configuration, HttpRequest request)
    {
        var configured = configuration["BaseUrl"]?.Trim().TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(configured) &&
            Uri.TryCreate(configured, UriKind.Absolute, out var configuredUri) &&
            (configuredUri.Scheme == Uri.UriSchemeHttp || configuredUri.Scheme == Uri.UriSchemeHttps))
        {
            return configuredUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        }

        var scheme = string.Equals(request.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http";
        var host = request.Host.HasValue ? request.Host.Value : "localhost";
        return $"{scheme}://{host}";
    }

    public static string SanitizeCsvCell(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "\"\"";
        }

        var sanitized = value.Replace("\r", " ").Replace("\n", " ");
        var first = sanitized[0];
        if (first is '=' or '+' or '-' or '@' or '\t')
        {
            sanitized = "'" + sanitized;
        }

        return "\"" + sanitized.Replace("\"", "\"\"") + "\"";
    }

    private static bool IsPrivateOrLoopbackHost(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!IPAddress.TryParse(host.Trim('[', ']'), out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return true;
        }

        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            return bytes[0] == 10
                || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                || (bytes[0] == 192 && bytes[1] == 168)
                || (bytes[0] == 169 && bytes[1] == 254)
                || bytes[0] == 0;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && bytes.Length == 16)
        {
            var isUniqueLocal = (bytes[0] & 0xFE) == 0xFC; // fc00::/7
            var isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80; // fe80::/10
            return isUniqueLocal || isLinkLocal || ip.Equals(IPAddress.IPv6Any);
        }

        return false;
    }
}

public sealed record ParsedUserAgent(string Browser, string OperatingSystem, string DeviceType);

public static class UserAgentParser
{
    public static ParsedUserAgent Parse(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return new ParsedUserAgent("Unknown", "Unknown", "Unknown");
        }

        var ua = userAgent.Length > 500 ? userAgent[..500] : userAgent;
        var lower = ua.ToLowerInvariant();

        var browser = lower switch
        {
            var s when s.Contains("edg/") || s.Contains("edgios") || s.Contains("edga") => "Edge",
            var s when s.Contains("opr/") || s.Contains("opera") => "Opera",
            var s when s.Contains("samsungbrowser") => "Samsung Internet",
            var s when s.Contains("firefox/") || s.Contains("fxios") => "Firefox",
            var s when s.Contains("chrome/") || s.Contains("crios") => "Chrome",
            var s when s.Contains("safari/") && !s.Contains("chrome") => "Safari",
            var s when s.Contains("curl/") => "curl",
            var s when s.Contains("python-requests") || s.Contains("httpx") => "Python",
            var s when s.Contains("bot") || s.Contains("crawler") || s.Contains("spider") => "Bot",
            _ => "Other"
        };

        var os = lower switch
        {
            var s when s.Contains("windows") => "Windows",
            var s when s.Contains("android") => "Android",
            var s when s.Contains("iphone") || s.Contains("ipad") || s.Contains("ipod") => "iOS",
            var s when s.Contains("mac os x") || s.Contains("macintosh") => "macOS",
            var s when s.Contains("cros") => "ChromeOS",
            var s when s.Contains("linux") => "Linux",
            _ => "Other"
        };

        var device = lower switch
        {
            var s when s.Contains("bot") || s.Contains("crawler") || s.Contains("spider") || s.Contains("curl/") => "Automated",
            var s when s.Contains("ipad") || s.Contains("tablet") => "Tablet",
            var s when s.Contains("mobi") || s.Contains("iphone") || s.Contains("android") => "Mobile",
            _ => "Desktop"
        };

        return new ParsedUserAgent(browser, os, device);
    }
}
