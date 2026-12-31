using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace URLForge.Security;

public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string encodedHash);
    void VerifyDummy(string password);
    bool NeedsRehash(string encodedHash);
    (bool IsValid, string? ErrorMessage) ValidatePasswordPolicy(string username, string email, string password);
}

/// <summary>
/// PBKDF2-HMAC-SHA512 password hasher using structured PHC-like encoding:
/// $pbkdf2-sha512$v=1$i={iterations}${base64url-salt}${base64url-hash}
/// </summary>
public sealed class PasswordHasher : IPasswordHasher
{
    private const string Prefix = "$pbkdf2-sha512$v=1$i=";
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const int MinAllowedIterations = 100_000;
    private const int MaxAllowedIterations = 2_000_000;
    public const int MinPasswordLength = 10;
    public const int MaxPasswordLength = 128;

    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password123", "password1234", "password123!", "qwerty1234", "qwerty12345",
        "1234567890", "12345678901", "admin12345", "letmein123", "welcome123",
        "iloveyou123", "abc1234567", "changeme123", "cum2pass123", "urlforge123"
    };

    private readonly int _iterations;
    private readonly string _dummyHash;

    public PasswordHasher(IOptions<SecurityOptions> options)
    {
        _iterations = Math.Clamp(options.Value.PasswordHashIterations, MinAllowedIterations, MaxAllowedIterations);
        _dummyHash = HashPassword("cum2-timing-equalization-placeholder");
    }

    public static PasswordHasher CreateWithIterations(int iterations) =>
        new(Options.Create(new SecurityOptions { PasswordHashIterations = iterations }));

    public string HashPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length > MaxPasswordLength)
        {
            throw new ArgumentException($"Password must not exceed {MaxPasswordLength} characters.", nameof(password));
        }

        var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            var derived = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes,
                salt,
                _iterations,
                HashAlgorithmName.SHA512,
                HashSizeBytes);

            try
            {
                return $"{Prefix}{_iterations}${Base64UrlEncode(salt)}${Base64UrlEncode(derived)}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public bool VerifyPassword(string password, string encodedHash)
    {
        if (string.IsNullOrEmpty(password) || password.Length > MaxPasswordLength || string.IsNullOrWhiteSpace(encodedHash))
        {
            return false;
        }

        if (!TryParse(encodedHash, out var iterations, out var salt, out var expectedHash))
        {
            return false;
        }

        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            var actualHash = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes,
                salt,
                iterations,
                HashAlgorithmName.SHA512,
                expectedHash.Length);

            try
            {
                return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actualHash);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public void VerifyDummy(string password)
    {
        var bounded = string.IsNullOrEmpty(password)
            ? "dummy"
            : password.Length > MaxPasswordLength ? password[..MaxPasswordLength] : password;
        _ = VerifyPassword(bounded, _dummyHash);
    }

    public bool NeedsRehash(string encodedHash)
    {
        if (!TryParse(encodedHash, out var iterations, out _, out var expectedHash))
        {
            return true;
        }

        return iterations < _iterations || expectedHash.Length < HashSizeBytes;
    }

    public (bool IsValid, string? ErrorMessage) ValidatePasswordPolicy(string username, string email, string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return (false, "Password is required.");
        }

        if (password.Length < MinPasswordLength)
        {
            return (false, $"Password must be at least {MinPasswordLength} characters long.");
        }

        if (password.Length > MaxPasswordLength)
        {
            return (false, $"Password must not exceed {MaxPasswordLength} characters.");
        }

        if (CommonPasswords.Contains(password))
        {
            return (false, "That password is too common. Choose a stronger password or passphrase.");
        }

        if (!string.IsNullOrWhiteSpace(username) &&
            password.Contains(username.Trim(), StringComparison.OrdinalIgnoreCase) &&
            username.Trim().Length >= 4)
        {
            return (false, "Password must not contain your username.");
        }

        if (!string.IsNullOrWhiteSpace(email))
        {
            var atIndex = email.IndexOf('@');
            var localPart = atIndex > 0 ? email[..atIndex].Trim() : email.Trim();
            if (localPart.Length >= 4 && password.Contains(localPart, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "Password must not contain your email address.");
            }
        }

        // NIST 800-63B friendly: passphrases >= 16 chars pass directly; shorter passwords need 3 of 4 classes.
        if (password.Length < 16)
        {
            var classes = 0;
            if (password.Any(char.IsLower)) classes++;
            if (password.Any(char.IsUpper)) classes++;
            if (password.Any(char.IsDigit)) classes++;
            if (password.Any(c => !char.IsLetterOrDigit(c))) classes++;

            if (classes < 3)
            {
                return (false, "Use at least 3 of: uppercase, lowercase, numbers, or symbols (or a 16+ character passphrase).");
            }
        }

        return (true, null);
    }

    private static bool TryParse(string encodedHash, out int iterations, out byte[] salt, out byte[] hash)
    {
        iterations = 0;
        salt = Array.Empty<byte>();
        hash = Array.Empty<byte>();

        if (!encodedHash.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var parts = encodedHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        // Expected: pbkdf2-sha512 | v=1 | i=310000 | salt | hash
        if (parts.Length != 5 || parts[1] != "v=1" || !parts[2].StartsWith("i=", StringComparison.Ordinal))
        {
            return false;
        }

        if (!int.TryParse(parts[2][2..], out iterations) ||
            iterations < MinAllowedIterations ||
            iterations > MaxAllowedIterations)
        {
            return false;
        }

        try
        {
            salt = Base64UrlDecode(parts[3]);
            hash = Base64UrlDecode(parts[4]);
            return salt.Length >= 16 && hash.Length >= 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    internal static string Base64UrlEncode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    internal static byte[] Base64UrlDecode(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        var remainder = padded.Length % 4;
        if (remainder == 2) padded += "==";
        else if (remainder == 3) padded += "=";
        else if (remainder == 1) throw new FormatException("Invalid Base64Url length.");
        return Convert.FromBase64String(padded);
    }
}
