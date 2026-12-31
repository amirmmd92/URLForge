using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using URLForge.Data;
using URLForge.Models;
using URLForge.Security;
using URLForge.Services;
using Xunit;

namespace URLForge.Tests;

public class OtpSecurityTests
{
    private static (KeyRing Ring, FieldEncryptionService Enc, OtpService Service) CreateOtpFixture()
    {
        var ring = KeyRing.FromMasterKey(RandomNumberGenerator.GetBytes(32));
        var enc = new FieldEncryptionService(ring);
        var opts = Options.Create(new EmailOptions());
        var service = new OtpService(null!, ring, enc, null!, null!, opts);
        return (ring, enc, service);
    }

    [Fact]
    public void KeyRing_DerivesDistinctOtpPepper()
    {
        var (ring, _, _) = CreateOtpFixture();
        Assert.Equal(32, ring.OtpPepper.Length);
        Assert.False(ring.OtpPepper.SequenceEqual(ring.EncryptionKey));
        Assert.False(ring.OtpPepper.SequenceEqual(ring.ApiKeyPepper));
        Assert.False(ring.OtpPepper.SequenceEqual(ring.VisitorHashPepper));
    }

    [Fact]
    public void GenerateOtpCode_ProducesSixAsciiDigits()
    {
        var (_, _, service) = CreateOtpFixture();
        var codes = Enumerable.Range(0, 100).Select(_ => service.GenerateOtpCode()).ToList();

        Assert.All(codes, c =>
        {
            Assert.Equal(6, c.Length);
            Assert.All(c, ch => Assert.True(char.IsAsciiDigit(ch)));
        });
        Assert.True(codes.Distinct().Count() > 95);
    }

    [Fact]
    public void ComputeOtpHash_BindsUserIdAndPurpose()
    {
        var (_, _, service) = CreateOtpFixture();
        var h1 = service.ComputeOtpHash(1, OtpPurposes.VerifyEmail, "482910");
        var h2 = service.ComputeOtpHash(2, OtpPurposes.VerifyEmail, "482910");
        var h3 = service.ComputeOtpHash(1, OtpPurposes.ResetPassword, "482910");
        var h4 = service.ComputeOtpHash(1, OtpPurposes.VerifyEmail, "482911");

        Assert.Equal(64, h1.Length);
        Assert.NotEqual(h1, h2);
        Assert.NotEqual(h1, h3);
        Assert.NotEqual(h1, h4);
    }

    [Fact]
    public void ChallengeCookie_RoundTripsAndRejectsTamperingAndExpiry()
    {
        var (_, _, service) = CreateOtpFixture();
        var valid = new OtpPendingChallenge(42, OtpPurposes.Login2Fa, true, "/Home/Dashboard", DateTime.UtcNow.AddMinutes(10));
        var token = service.ProtectChallenge(valid);

        var decoded = service.UnprotectChallenge(token);
        Assert.NotNull(decoded);
        Assert.Equal(42, decoded!.UserId);
        Assert.Equal(OtpPurposes.Login2Fa, decoded.Purpose);
        Assert.True(decoded.RememberMe);
        Assert.Equal("/Home/Dashboard", decoded.ReturnUrl);

        var tampered = token[..^2] + (token.EndsWith("AA") ? "BB" : "AA");
        Assert.Null(service.UnprotectChallenge(tampered));

        var expired = new OtpPendingChallenge(42, OtpPurposes.Login2Fa, false, null, DateTime.UtcNow.AddSeconds(-1));
        Assert.Null(service.UnprotectChallenge(service.ProtectChallenge(expired)));
    }

    [Theory]
    [InlineData("alice.smith@example.com", "al***@example.com")]
    [InlineData("info@cum2.ir", "in***@cum2.ir")]
    [InlineData("a@b.com", "a***@b.com")]
    [InlineData("invalid-email", "***")]
    [InlineData(null, "***")]
    public void MaskEmail_RedactsLocalPart(string? input, string expected)
    {
        Assert.Equal(expected, OtpService.MaskEmail(input));
    }
}
