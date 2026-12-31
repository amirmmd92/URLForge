using System.ComponentModel.DataAnnotations;

namespace URLForge.Models;

public class User
{
    [Key]
    public int Id { get; set; }

    [Required]
    [MaxLength(64)]
    public string Username { get; set; } = string.Empty;

    [Required]
    [MaxLength(64)]
    public string NormalizedUsername { get; set; } = string.Empty;

    [Required]
    [MaxLength(256)]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    [MaxLength(256)]
    public string NormalizedEmail { get; set; } = string.Empty;

    [Required]
    [MaxLength(256)]
    public string PasswordHash { get; set; } = string.Empty;

    /// <summary>
    /// CSPRNG stamp rotated on password change, session revocation, or privilege change.
    /// Verified during CookieAuthenticationEvents.OnValidatePrincipal.
    /// </summary>
    [Required]
    [MaxLength(64)]
    public string SecurityStamp { get; set; } = string.Empty;

    public bool IsAdmin { get; set; }

    public bool EmailVerified { get; set; }

    public DateTime? EmailVerifiedAt { get; set; }

    public bool TwoFactorEnabled { get; set; }

    public int FailedLoginAttempts { get; set; }

    public DateTime? LockoutEndUtc { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public DateTime? LastLoginAt { get; set; }

    public virtual ICollection<ShortLink> ShortLinks { get; set; } = new List<ShortLink>();
    public virtual ICollection<ApiKey> ApiKeys { get; set; } = new List<ApiKey>();
}
