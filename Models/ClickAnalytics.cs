using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace URLForge.Models;

public class ClickAnalytics
{
    [Key]
    public int Id { get; set; }

    [Required]
    public int ShortLinkId { get; set; }

    [ForeignKey(nameof(ShortLinkId))]
    public virtual ShortLink ShortLink { get; set; } = null!;

    /// <summary>
    /// Keyed HMAC-SHA256 hash of normalized visitor IP for unique-click deduplication without storing plaintext IPs.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public string VisitorHash { get; set; } = string.Empty;

    /// <summary>
    /// Anonymized visitor IP (/24 IPv4, /48 IPv6).
    /// </summary>
    [MaxLength(64)]
    public string? MaskedIp { get; set; }

    /// <summary>
    /// Optional AES-256-GCM encrypted full IP address (populated only when Security:StoreEncryptedIp is true).
    /// </summary>
    [MaxLength(512)]
    public string? EncryptedIp { get; set; }

    [MaxLength(500)]
    public string? UserAgent { get; set; }

    [MaxLength(40)]
    public string? Browser { get; set; }

    [MaxLength(40)]
    public string? OperatingSystem { get; set; }

    [MaxLength(24)]
    public string? DeviceType { get; set; }

    [MaxLength(200)]
    public string? RefererHost { get; set; }

    public DateTime ClickedAt { get; set; } = DateTime.UtcNow;
}
