using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace URLForge.Security;

public interface IKeyRing
{
    byte[] EncryptionKey { get; }
    byte[] ApiKeyPepper { get; }
    byte[] VisitorHashPepper { get; }
    byte[] OtpPepper { get; }
}

/// <summary>
/// Derives domain-separated 256-bit cryptographic sub-keys using HKDF-SHA256.
/// In Development, persists a generated local master key under App_Data/dev-master.key (gitignored).
/// In Production, fails fast if no valid master key or explicit secrets are supplied.
/// </summary>
public sealed class KeyRing : IKeyRing
{
    private const int KeySizeBytes = 32;
    private static readonly byte[] HkdfSalt = Encoding.UTF8.GetBytes("Cum2.KeyRing.Salt.v1");

    public byte[] EncryptionKey { get; }
    public byte[] ApiKeyPepper { get; }
    public byte[] VisitorHashPepper { get; }
    public byte[] OtpPepper { get; }

    public KeyRing(
        IOptions<SecurityOptions> options,
        IHostEnvironment environment,
        ILogger<KeyRing> logger)
    {
        var cfg = options.Value;
        var masterKey = ResolveMasterKey(cfg, environment, logger);

        try
        {
            EncryptionKey = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                masterKey,
                KeySizeBytes,
                HkdfSalt,
                Encoding.UTF8.GetBytes("Cum2/AES-256-GCM/FieldEncryption/v1"));

            ApiKeyPepper = !string.IsNullOrWhiteSpace(cfg.ApiKeyPepper)
                ? DeriveFromSecret(cfg.ApiKeyPepper, "Cum2/HMAC-SHA256/ApiKeyPepper/v1")
                : HKDF.DeriveKey(
                    HashAlgorithmName.SHA256,
                    masterKey,
                    KeySizeBytes,
                    HkdfSalt,
                    Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/ApiKeyPepper/v1"));

            VisitorHashPepper = !string.IsNullOrWhiteSpace(cfg.VisitorHashPepper)
                ? DeriveFromSecret(cfg.VisitorHashPepper, "Cum2/HMAC-SHA256/VisitorHash/v1")
                : HKDF.DeriveKey(
                    HashAlgorithmName.SHA256,
                    masterKey,
                    KeySizeBytes,
                    HkdfSalt,
                    Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/VisitorHash/v1"));

            OtpPepper = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                masterKey,
                KeySizeBytes,
                HkdfSalt,
                Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/EmailOtp/v1"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    /// <summary>
    /// Internal constructor for unit tests and isolated key provisioning.
    /// </summary>
    private KeyRing(byte[] masterKey)
    {
        if (masterKey is null || masterKey.Length < KeySizeBytes)
        {
            throw new ArgumentException($"Master key must be at least {KeySizeBytes} bytes.", nameof(masterKey));
        }

        EncryptionKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            KeySizeBytes,
            HkdfSalt,
            Encoding.UTF8.GetBytes("Cum2/AES-256-GCM/FieldEncryption/v1"));

        ApiKeyPepper = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            KeySizeBytes,
            HkdfSalt,
            Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/ApiKeyPepper/v1"));

        VisitorHashPepper = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            KeySizeBytes,
            HkdfSalt,
            Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/VisitorHash/v1"));

        OtpPepper = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            KeySizeBytes,
            HkdfSalt,
            Encoding.UTF8.GetBytes("Cum2/HMAC-SHA256/EmailOtp/v1"));
    }

    public static KeyRing FromMasterKey(byte[] masterKey) => new(masterKey);

    private static byte[] ResolveMasterKey(
        SecurityOptions cfg,
        IHostEnvironment environment,
        ILogger<KeyRing> logger)
    {
        if (!string.IsNullOrWhiteSpace(cfg.EncryptionKeyBase64))
        {
            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(cfg.EncryptionKeyBase64.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException(
                    "Security:EncryptionKeyBase64 is not valid Base64. Supply a 32-byte Base64-encoded key.", ex);
            }

            if (decoded.Length != KeySizeBytes)
            {
                CryptographicOperations.ZeroMemory(decoded);
                throw new InvalidOperationException(
                    $"Security:EncryptionKeyBase64 must decode to exactly {KeySizeBytes} bytes (256 bits).");
            }

            return decoded;
        }

        if (environment.IsDevelopment())
        {
            var appDataDir = Path.Combine(environment.ContentRootPath, "App_Data");
            var keyPath = Path.Combine(appDataDir, "dev-master.key");

            if (File.Exists(keyPath))
            {
                var existingText = File.ReadAllText(keyPath).Trim();
                var existingBytes = Convert.FromBase64String(existingText);
                if (existingBytes.Length == KeySizeBytes)
                {
                    return existingBytes;
                }
            }

            Directory.CreateDirectory(appDataDir);
            var generated = RandomNumberGenerator.GetBytes(KeySizeBytes);
            File.WriteAllText(keyPath, Convert.ToBase64String(generated));
            logger.LogWarning(
                "Generated a local development master key at App_Data/dev-master.key. " +
                "Configure Security__EncryptionKeyBase64 before deploying to production.");
            return generated;
        }

        throw new InvalidOperationException(
            "Security:EncryptionKeyBase64 is required outside Development. " +
            "Generate one with: openssl rand -base64 32 (or RandomNumberGenerator.GetBytes(32)).");
    }

    private static byte[] DeriveFromSecret(string secret, string info)
    {
        var inputBytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                inputBytes,
                KeySizeBytes,
                HkdfSalt,
                Encoding.UTF8.GetBytes(info));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputBytes);
        }
    }
}
