using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace URLForge.Security;

public sealed record GeneratedApiKey(string FullKey, string Prefix, string Hash);

public interface ITokenCrypto
{
    string GenerateShortCode(int length = 7);
    GeneratedApiKey GenerateApiKey();
    string? ExtractApiKeyPrefix(string rawApiKey);
    string HashApiKey(string rawApiKey);
    bool VerifyApiKeyHash(string rawApiKey, string storedHash);
    string GenerateSecurityStamp();
    string ComputeVisitorHash(string? ipAddress);
    string MaskIpAddress(string? ipAddress);
}

public sealed class TokenCrypto : ITokenCrypto
{
    private const string Base62Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    public const string ApiKeyPrefixTag = "uf_";
    private const int ApiKeyIdLength = 8;
    private const int ApiKeySecretBytes = 32; // 256 bits of entropy

    private readonly IKeyRing _keyRing;

    public TokenCrypto(IKeyRing keyRing)
    {
        _keyRing = keyRing;
    }

    public string GenerateShortCode(int length = 7)
    {
        if (length < 4 || length > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Short code length must be between 4 and 32.");
        }

        return RandomNumberGenerator.GetString(Base62Alphabet, length);
    }

    public GeneratedApiKey GenerateApiKey()
    {
        var idPart = RandomNumberGenerator.GetString(Base62Alphabet, ApiKeyIdLength);
        var secretBytes = RandomNumberGenerator.GetBytes(ApiKeySecretBytes);
        try
        {
            var prefix = $"{ApiKeyPrefixTag}{idPart}";
            var secret = PasswordHasher.Base64UrlEncode(secretBytes);
            var fullKey = $"{prefix}_{secret}";
            var hash = HashApiKey(fullKey);
            return new GeneratedApiKey(fullKey, prefix, hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    public string? ExtractApiKeyPrefix(string rawApiKey)
    {
        if (string.IsNullOrWhiteSpace(rawApiKey) || rawApiKey.Length > 128)
        {
            return null;
        }

        if (!rawApiKey.StartsWith(ApiKeyPrefixTag, StringComparison.Ordinal))
        {
            return null;
        }

        // Expected format: uf_<8-char-id>_<secret>
        var secondUnderscore = rawApiKey.IndexOf('_', ApiKeyPrefixTag.Length);
        if (secondUnderscore <= ApiKeyPrefixTag.Length || secondUnderscore > 20)
        {
            return null;
        }

        var prefix = rawApiKey[..secondUnderscore];
        return prefix.Length == ApiKeyPrefixTag.Length + ApiKeyIdLength ? prefix : null;
    }

    public string HashApiKey(string rawApiKey)
    {
        var input = Encoding.UTF8.GetBytes(rawApiKey);
        var mac = HMACSHA256.HashData(_keyRing.ApiKeyPepper, input);
        return Convert.ToHexStringLower(mac);
    }

    public bool VerifyApiKeyHash(string rawApiKey, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(rawApiKey) || string.IsNullOrWhiteSpace(storedHash) || storedHash.Length != 64)
        {
            return false;
        }

        var computedHex = HashApiKey(rawApiKey);
        return ConstantTimeEquals(computedHex, storedHash);
    }

    public string GenerateSecurityStamp()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return PasswordHasher.Base64UrlEncode(bytes);
    }

    public string ComputeVisitorHash(string? ipAddress)
    {
        var normalized = NormalizeIp(ipAddress) ?? "unknown";
        var mac = HMACSHA256.HashData(_keyRing.VisitorHashPepper, Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexStringLower(mac);
    }

    public string MaskIpAddress(string? ipAddress)
    {
        var normalized = NormalizeIp(ipAddress);
        if (normalized is null || !IPAddress.TryParse(normalized, out var ip))
        {
            return "Unknown";
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            if (IPAddress.IsLoopback(ip))
            {
                return "127.0.0.0";
            }

            bytes[3] = 0; // /24 anonymization
            return new IPAddress(bytes).ToString();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && bytes.Length == 16)
        {
            if (IPAddress.IsLoopback(ip))
            {
                return "::1";
            }

            for (var i = 6; i < 16; i++)
            {
                bytes[i] = 0; // /48 anonymization
            }

            return new IPAddress(bytes).ToString();
        }

        return "Unknown";
    }

    public static bool ConstantTimeEquals(string a, string b)
    {
        var aBytes = Encoding.UTF8.GetBytes(a);
        var bBytes = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }

    public static string SanitizeForLog(string? value, int maxLength = 200)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        foreach (var ch in value)
        {
            if (sb.Length >= maxLength)
            {
                break;
            }

            sb.Append(char.IsControl(ch) ? ' ' : ch);
        }

        return sb.ToString().Trim();
    }

    private static string? NormalizeIp(string? ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
        {
            return null;
        }

        if (!IPAddress.TryParse(ipAddress.Trim(), out var parsed))
        {
            return null;
        }

        if (parsed.IsIPv4MappedToIPv6)
        {
            parsed = parsed.MapToIPv4();
        }

        return parsed.ToString();
    }
}
