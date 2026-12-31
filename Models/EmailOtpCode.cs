using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace URLForge.Models;

public static class OtpPurposes
{
    public const string VerifyEmail = "verify_email";
    public const string Login2Fa = "login_2fa";
    public const string ResetPassword = "reset_password";
}

public class EmailOtpCode
{
    [Key]
    public long Id { get; set; }

    [Required]
    public int UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public virtual User User { get; set; } = null!;

    [Required]
    [MaxLength(32)]
    public string Purpose { get; set; } = string.Empty;

    /// <summary>
    /// Lowercase hex HMAC-SHA256 of "{userId}:{purpose}:{code}" keyed with KeyRing.OtpPepper.
    /// Plaintext OTP codes are never persisted.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public string CodeHash { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime ExpiresAt { get; set; }

    public int AttemptCount { get; set; }

    public DateTime? ConsumedAt { get; set; }

    [MaxLength(64)]
    public string? RequestIpHash { get; set; }
}
