namespace URLForge.Security;

public sealed class SecurityOptions
{
    public const string SectionName = "Security";

    /// <summary>
    /// Base64-encoded 256-bit (32-byte) master key used via HKDF-SHA256 to derive
    /// domain-separated keys for AES-256-GCM field encryption, API key HMAC, and visitor hashing.
    /// Required in non-Development environments unless explicit peppers are provided and StoreEncryptedIp is false.
    /// </summary>
    public string? EncryptionKeyBase64 { get; set; }

    /// <summary>
    /// Optional explicit pepper override for API key HMAC-SHA256 hashing.
    /// </summary>
    public string? ApiKeyPepper { get; set; }

    /// <summary>
    /// Optional explicit pepper override for visitor IP pseudonymization (HMAC-SHA256).
    /// </summary>
    public string? VisitorHashPepper { get; set; }

    /// <summary>
    /// When true, encrypts full visitor IP using AES-256-GCM alongside masked IP and visitor hash.
    /// Defaults to false (privacy-first: only masked IP and HMAC visitor hash are persisted).
    /// </summary>
    public bool StoreEncryptedIp { get; set; } = false;

    /// <summary>
    /// PBKDF2-HMAC-SHA512 iteration count (OWASP 2023+ baseline is 210,000; default 310,000).
    /// </summary>
    public int PasswordHashIterations { get; set; } = 310_000;

    public int MaxFailedLoginAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 15;
    public int SessionTimeoutHours { get; set; } = 168;
    public int MaxApiKeysPerUser { get; set; } = 10;
    public bool AllowFirstUserAutoAdmin { get; set; } = true;
    public bool BlockPrivateNetworkTargets { get; set; } = false;
    public bool TrustForwardedHeaders { get; set; } = false;
}
