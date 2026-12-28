using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace URLForge.Models;

public class ShortLink
{
    [Key]
    public int Id { get; set; }

    [Required]
    [MaxLength(32)]
    public string ShortCode { get; set; } = string.Empty;

    [Required]
    [MaxLength(2048)]
    public string OriginalUrl { get; set; } = string.Empty;

    [MaxLength(120)]
    public string? Title { get; set; }

    /// <summary>
    /// Optional PBKDF2-HMAC-SHA512 hash to gate redirect behind a link passphrase.
    /// </summary>
    [MaxLength(256)]
    public string? PasswordHash { get; set; }

    /// <summary>
    /// Nullable: anonymous links have no owner and are not tracked for analytics.
    /// </summary>
    public int? UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public virtual User? User { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime? ExpiresAt { get; set; }

    public bool IsActive { get; set; } = true;

    public virtual ICollection<ClickAnalytics> ClickAnalytics { get; set; } = new List<ClickAnalytics>();

    [NotMapped]
    public bool HasAnalytics => UserId.HasValue;

    [NotMapped]
    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value <= DateTime.UtcNow;

    [NotMapped]
    public bool IsPasswordProtected => !string.IsNullOrEmpty(PasswordHash);
}
