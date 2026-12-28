using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace URLForge.Models;

public class ApiKey
{
    [Key]
    public int Id { get; set; }

    [Required]
    public int UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public virtual User User { get; set; } = null!;

    /// <summary>
    /// Non-secret lookup prefix (e.g., uf_a1b2c3d4) displayed in UI instead of the full secret.
    /// </summary>
    [Required]
    [MaxLength(16)]
    public string KeyPrefix { get; set; } = string.Empty;

    /// <summary>
    /// Lowercase hex HMAC-SHA256 digest of the full 256-bit API key. Plaintext keys are never persisted.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public string KeyHash { get; set; } = string.Empty;

    [MaxLength(200)]
    public string? Description { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime? ExpiresAt { get; set; }

    public bool IsActive { get; set; } = true;

    public DateTime? RevokedAt { get; set; }

    public DateTime? LastUsedAt { get; set; }

    [NotMapped]
    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value <= DateTime.UtcNow;
}
