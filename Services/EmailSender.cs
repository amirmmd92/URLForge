using System.Net;
using System.Net.Mail;
using System.Net.Mime;
using System.Text;
using Microsoft.Extensions.Options;
using URLForge.Models;
using URLForge.Security;

namespace URLForge.Services;

public interface IEmailSender
{
    Task<bool> SendOtpEmailAsync(string toEmail, string username, string code, string purpose, int expiryMinutes, CancellationToken cancellationToken = default);
}

public sealed class SmtpEmailSender : IEmailSender
{
    private readonly EmailOptions _options;
    private readonly IHostEnvironment _environment;
    private readonly ILogger<SmtpEmailSender> _logger;

    public SmtpEmailSender(
        IOptions<EmailOptions> options,
        IHostEnvironment environment,
        ILogger<SmtpEmailSender> logger)
    {
        _options = options.Value;
        _environment = environment;
        _logger = logger;
    }

    public async Task<bool> SendOtpEmailAsync(
        string toEmail,
        string username,
        string code,
        string purpose,
        int expiryMinutes,
        CancellationToken cancellationToken = default)
    {
        var safeTo = TokenCrypto.SanitizeForLog(toEmail, 256);
        var safeUsername = TokenCrypto.SanitizeForLog(username, 64);

        if (!_options.Enabled)
        {
            if (_environment.IsDevelopment())
            {
                _logger.LogWarning(
                    "SMTP is disabled in Development. Simulated OTP delivery for {Purpose} to {Email}: {Code} (expires in {Minutes}m)",
                    purpose,
                    OtpService.MaskEmail(safeTo),
                    code,
                    expiryMinutes);
                return true;
            }

            _logger.LogError("SMTP delivery is disabled outside Development; cannot send OTP email.");
            return false;
        }

        if (string.IsNullOrWhiteSpace(_options.SmtpHost) || string.IsNullOrWhiteSpace(_options.FromAddress))
        {
            _logger.LogError("SMTP host or FromAddress is missing in Email configuration.");
            return false;
        }

        var (subject, heading, bodyLead) = purpose switch
        {
            OtpPurposes.VerifyEmail => (
                "Verify your Cum2 email address",
                "Confirm your email address",
                "Enter the code below to verify your email address and activate your Cum2 account."),
            OtpPurposes.Login2Fa => (
                "Your Cum2 sign-in code",
                "Two-step verification",
                "Enter this one-time code to finish signing in to your Cum2 account."),
            OtpPurposes.ResetPassword => (
                "Reset your Cum2 password",
                "Password reset code",
                "Enter the code below on Cum2 to choose a new password for your account."),
            _ => (
                "Your Cum2 verification code",
                "Verification code",
                "Use the code below to complete your request on Cum2.")
        };

        var plainText = BuildPlainText(safeUsername, heading, bodyLead, code, expiryMinutes);
        var htmlBody = BuildHtml(safeUsername, heading, bodyLead, code, expiryMinutes);

        try
        {
            using var message = new MailMessage
            {
                From = new MailAddress(
                    TokenCrypto.SanitizeForLog(_options.FromAddress, 256),
                    TokenCrypto.SanitizeForLog(_options.FromName, 80),
                    Encoding.UTF8),
                Subject = TokenCrypto.SanitizeForLog(subject, 120),
                SubjectEncoding = Encoding.UTF8,
                BodyEncoding = Encoding.UTF8,
                IsBodyHtml = false
            };

            message.To.Add(new MailAddress(safeTo));
            message.ReplyToList.Add(new MailAddress(TokenCrypto.SanitizeForLog(_options.FromAddress, 256)));

            // Multipart/alternative (plain-text + HTML) improves deliverability across Gmail/Outlook.
            message.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(plainText, Encoding.UTF8, MediaTypeNames.Text.Plain));
            message.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(htmlBody, Encoding.UTF8, MediaTypeNames.Text.Html));

            using var client = new SmtpClient(_options.SmtpHost.Trim(), _options.SmtpPort)
            {
                EnableSsl = _options.EnableSsl,
                DeliveryMethod = SmtpDeliveryMethod.Network,
                Timeout = 15_000,
                UseDefaultCredentials = false
            };

            if (!string.IsNullOrWhiteSpace(_options.SmtpUsername))
            {
                client.Credentials = new NetworkCredential(_options.SmtpUsername.Trim(), _options.SmtpPassword ?? string.Empty);
            }

            cancellationToken.ThrowIfCancellationRequested();
            await client.SendMailAsync(message, cancellationToken);

            _logger.LogInformation("OTP email dispatched for {Purpose} to {MaskedEmail}", purpose, OtpService.MaskEmail(safeTo));
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send OTP email for {Purpose} to {MaskedEmail} via {Host}:{Port}",
                purpose, OtpService.MaskEmail(safeTo), _options.SmtpHost, _options.SmtpPort);
            return false;
        }
    }

    private static string BuildPlainText(string username, string heading, string lead, string code, int expiryMinutes)
    {
        return
            $"Cum2 (https://cum2.ir)\n" +
            $"----------------------------------------\n\n" +
            $"{heading}\n\n" +
            $"Hi {username},\n\n" +
            $"{lead}\n\n" +
            $"Verification code: {code}\n\n" +
            $"This code expires in {expiryMinutes} minutes and can only be used once.\n" +
            $"Never share this code with anyone. Cum2 staff will never ask for it.\n\n" +
            $"If you did not request this email, you can safely ignore it.\n\n" +
            $"— Cum2 Security (https://cum2.ir)\n";
    }

    private static string BuildHtml(string username, string heading, string lead, string code, int expiryMinutes)
    {
        var encUser = WebUtility.HtmlEncode(username);
        var encHeading = WebUtility.HtmlEncode(heading);
        var encLead = WebUtility.HtmlEncode(lead);
        var encCode = WebUtility.HtmlEncode(code);

        return $@"<!DOCTYPE html>
<html lang=""en"">
<head>
  <meta charset=""utf-8"" />
  <meta name=""viewport"" content=""width=device-width,initial-scale=1"" />
  <title>{encHeading}</title>
</head>
<body style=""margin:0;padding:0;background-color:#f6f6f4;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#141413;"">
  <table role=""presentation"" width=""100%"" cellpadding=""0"" cellspacing=""0"" style=""background-color:#f6f6f4;padding:32px 16px;"">
    <tr>
      <td align=""center"">
        <table role=""presentation"" width=""100%"" cellpadding=""0"" cellspacing=""0"" style=""max-width:520px;background-color:#ffffff;border:1px solid #e1e0d9;border-radius:12px;overflow:hidden;"">
          <tr>
            <td style=""height:4px;background-color:#0f6a4a;line-height:4px;font-size:0;"">&nbsp;</td>
          </tr>
          <tr>
            <td style=""padding:28px 32px 12px 32px;"">
              <div style=""font-size:16px;font-weight:700;letter-spacing:-0.02em;color:#141413;"">Cum2 <span style=""color:#66665f;font-weight:500;font-size:13px;"">/ cum2.ir</span></div>
              <h1 style=""margin:20px 0 8px 0;font-size:22px;line-height:1.25;letter-spacing:-0.02em;color:#141413;"">{encHeading}</h1>
              <p style=""margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#4a4a45;"">Hi {encUser},</p>
              <p style=""margin:0 0 24px 0;font-size:14px;line-height:1.6;color:#4a4a45;"">{encLead}</p>
            </td>
          </tr>
          <tr>
            <td style=""padding:0 32px 24px 32px;"">
              <div style=""background-color:#f6f6f4;border:1px solid #e1e0d9;border-radius:10px;padding:20px;text-align:center;"">
                <div style=""font-size:11px;font-weight:600;letter-spacing:0.12em;text-transform:uppercase;color:#66665f;margin-bottom:8px;"">One-Time Verification Code</div>
                <div style=""font-family:Consolas,'Cascadia Mono','Courier New',monospace;font-size:34px;font-weight:700;letter-spacing:0.28em;color:#0f6a4a;padding-left:0.28em;"">{encCode}</div>
                <div style=""font-size:12px;color:#66665f;margin-top:10px;"">Expires in {expiryMinutes} minutes · Single use</div>
              </div>
            </td>
          </tr>
          <tr>
            <td style=""padding:0 32px 28px 32px;border-top:1px solid #efefe9;"">
              <p style=""margin:18px 0 0 0;font-size:12px;line-height:1.6;color:#66665f;"">
                Never share this code with anyone. If you did not request this verification email, you can safely ignore it—your account remains secure.
              </p>
              <p style=""margin:12px 0 0 0;font-size:12px;color:#8a8a82;"">
                &copy; {DateTime.UtcNow.Year} Cum2 · <a href=""https://cum2.ir"" style=""color:#0f6a4a;text-decoration:none;"">cum2.ir</a>
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>";
    }
}
