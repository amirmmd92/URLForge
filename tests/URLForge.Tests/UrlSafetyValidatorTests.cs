using URLForge.Security;
using Xunit;

namespace URLForge.Tests;

public class UrlSafetyValidatorTests
{
    [Theory]
    [InlineData("https://example.com/path?a=1", true)]
    [InlineData("http://docs.example.org", true)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("JAVASCRIPT:alert(1)", false)]
    [InlineData("data:text/html,<script>alert(1)</script>", false)]
    [InlineData("vbscript:msgbox(1)", false)]
    [InlineData("file:///etc/passwd", false)]
    [InlineData("ftp://files.example.com/a", false)]
    [InlineData("//evil.example.com", false)]
    [InlineData("https://trusted.com@evil.example/phish", false)]
    [InlineData("https://example.com\r\nSet-Cookie: a=1", false)]
    [InlineData("", false)]
    public void ValidateDestinationUrl_BlocksUnsafeSchemesAndTricks(string url, bool expected)
    {
        var (isValid, _, _) = UrlSafetyValidator.ValidateDestinationUrl(url);
        Assert.Equal(expected, isValid);
    }

    [Theory]
    [InlineData("http://localhost:8080/secret", true, false)]
    [InlineData("http://127.0.0.1/admin", true, false)]
    [InlineData("http://169.254.169.254/latest/meta-data", true, false)]
    [InlineData("http://10.0.0.5/internal", true, false)]
    [InlineData("http://192.168.1.1/router", true, false)]
    [InlineData("https://github.com/amirmmd92/URLForge", true, true)]
    public void ValidateDestinationUrl_BlocksPrivateNetworksWhenEnabled(string url, bool blockPrivate, bool expected)
    {
        var (isValid, _, _) = UrlSafetyValidator.ValidateDestinationUrl(url, blockPrivate);
        Assert.Equal(expected, isValid);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("my-custom-link", true)]
    [InlineData("release_2026", true)]
    [InlineData("ab", false)]
    [InlineData("-leading-dash", false)]
    [InlineData("admin", false)]
    [InlineData("API", false)]
    [InlineData("has space", false)]
    [InlineData("xss<script>", false)]
    public void ValidateCustomCode_EnforcesAllowlistAndReservedWords(string? code, bool expected)
    {
        var (isValid, _, _) = UrlSafetyValidator.ValidateCustomCode(code);
        Assert.Equal(expected, isValid);
    }

    [Fact]
    public void SanitizeCsvCell_NeutralizesFormulaInjection()
    {
        Assert.Equal("\"'=CMD|' /C calc'!A0\"", UrlSafetyValidator.SanitizeCsvCell("=CMD|' /C calc'!A0"));
        Assert.Equal("\"'+1+1\"", UrlSafetyValidator.SanitizeCsvCell("+1+1"));
        Assert.Equal("\"'@SUM(A1)\"", UrlSafetyValidator.SanitizeCsvCell("@SUM(A1)"));
        Assert.Equal("\"safe \"\"quoted\"\"\"", UrlSafetyValidator.SanitizeCsvCell("safe \"quoted\""));
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0", "Edge", "Windows", "Desktop")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1", "Safari", "iOS", "Mobile")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "Firefox", "Linux", "Desktop")]
    [InlineData("curl/8.4.0", "curl", "Other", "Automated")]
    public void UserAgentParser_ExtractsBrowserOsAndDevice(string ua, string browser, string os, string device)
    {
        var parsed = UserAgentParser.Parse(ua);
        Assert.Equal(browser, parsed.Browser);
        Assert.Equal(os, parsed.OperatingSystem);
        Assert.Equal(device, parsed.DeviceType);
    }
}
