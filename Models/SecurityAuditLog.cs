using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace URLForge.Models;

public class SecurityAuditLog
{
    [Key]
    public long Id { get; set; }

    public int? UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public virtual User? User { get; set; }

    [Required]
    [MaxLength(64)]
    public string EventType { get; set; } = string.Empty;

    [MaxLength(128)]
    public string? Subject { get; set; }

    [MaxLength(400)]
    public string? Detail { get; set; }

    [MaxLength(64)]
    public string? IpHash { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
