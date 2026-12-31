namespace URLForge.Security;

public sealed class EmailOptions
{
    public const string SectionName = "Email";

    /// <summary>
    /// Enables SMTP email delivery. When false in Development, OTP flows log a warning instead of connecting to SMTP.
    /// </summary>
    public bool Enabled { get; set; } = false;

    /// <summary>
    /// When true, newly registered accounts must verify their email via 6-digit OTP before signing in.
    /// </summary>
    public bool RequireEmailVerification { get; set; } = true;

    public string SmtpHost { get; set; } = "mail.cum2.ir";
    public int SmtpPort { get; set; } = 587;
    public bool EnableSsl { get; set; } = true;
    public string? SmtpUsername { get; set; }
    public string? SmtpPassword { get; set; }

    public string FromAddress { get; set; } = "info@cum2.ir";
    public string FromName { get; set; } = "Cum2";

    public int OtpExpiryMinutes { get; set; } = 10;
    public int ResendCooldownSeconds { get; set; } = 60;
    public int MaxOtpPerHour { get; set; } = 5;
    public int MaxVerifyAttempts { get; set; } = 5;
}
