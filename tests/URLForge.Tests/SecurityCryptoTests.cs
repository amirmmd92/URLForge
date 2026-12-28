using System.Security.Cryptography;
using URLForge.Security;
using Xunit;

namespace URLForge.Tests;

public class SecurityCryptoTests
{
    private static KeyRing CreateTestKeyRing() => KeyRing.FromMasterKey(RandomNumberGenerator.GetBytes(32));

    [Fact]
    public void KeyRing_DerivesDistinctDomainSeparatedSubKeys()
    {
        var ring = CreateTestKeyRing();
        Assert.Equal(32, ring.EncryptionKey.Length);
        Assert.Equal(32, ring.ApiKeyPepper.Length);
        Assert.Equal(32, ring.VisitorHashPepper.Length);
        Assert.False(ring.EncryptionKey.SequenceEqual(ring.ApiKeyPepper));
        Assert.False(ring.ApiKeyPepper.SequenceEqual(ring.VisitorHashPepper));
        Assert.False(ring.EncryptionKey.SequenceEqual(ring.VisitorHashPepper));
    }

    [Fact]
    public void TokenCrypto_ApiKeyGenerationAndVerification_Works()
    {
        var crypto = new TokenCrypto(CreateTestKeyRing());
        var generated = crypto.GenerateApiKey();

        Assert.StartsWith("uf_", generated.FullKey);
        Assert.Equal(generated.Prefix, crypto.ExtractApiKeyPrefix(generated.FullKey));
        Assert.Equal(64, generated.Hash.Length);
        Assert.True(crypto.VerifyApiKeyHash(generated.FullKey, generated.Hash));
        Assert.False(crypto.VerifyApiKeyHash(generated.FullKey + "x", generated.Hash));
        Assert.Null(crypto.ExtractApiKeyPrefix("duswa_legacyplaintextkey"));
    }

    [Fact]
    public void TokenCrypto_ShortCodes_UseBase62AndValidLength()
    {
        var crypto = new TokenCrypto(CreateTestKeyRing());
        var codes = Enumerable.Range(0, 50).Select(_ => crypto.GenerateShortCode(7)).ToList();

        Assert.All(codes, c =>
        {
            Assert.Equal(7, c.Length);
            Assert.All(c, ch => Assert.True(char.IsAsciiLetterOrDigit(ch)));
        });
        Assert.Equal(codes.Count, codes.Distinct().Count());
    }

    [Theory]
    [InlineData("203.0.113.42", "203.0.113.0")]
    [InlineData("::ffff:198.51.100.77", "198.51.100.0")]
    [InlineData("127.0.0.1", "127.0.0.0")]
    [InlineData("2001:db8:abcd:1234:5678::1", "2001:db8:abcd::")]
    [InlineData(null, "Unknown")]
    public void TokenCrypto_MaskIpAddress_AnonymizesProperly(string? input, string expected)
    {
        var crypto = new TokenCrypto(CreateTestKeyRing());
        Assert.Equal(expected, crypto.MaskIpAddress(input));
    }

    [Fact]
    public void FieldEncryption_RoundTripsAndDetectsTamperingAndWrongPurpose()
    {
        var service = new FieldEncryptionService(CreateTestKeyRing());
        var cipher1 = service.Encrypt("203.0.113.42", "click-ip:1");
        var cipher2 = service.Encrypt("203.0.113.42", "click-ip:1");

        Assert.NotEqual(cipher1, cipher2); // Random 96-bit nonce per encryption
        Assert.StartsWith("v1.", cipher1);
        Assert.Equal("203.0.113.42", service.Decrypt(cipher1, "click-ip:1"));
        Assert.Null(service.Decrypt(cipher1, "click-ip:2")); // AAD mismatch rejected

        var parts = cipher1.Split('.');
        parts[3] = parts[3][..^1] + (parts[3].EndsWith('A') ? 'B' : 'A');
        Assert.Null(service.Decrypt(string.Join('.', parts), "click-ip:1")); // Auth tag check fails
    }

    [Fact]
    public void SanitizeForLog_StripsControlChars()
    {
        var dirty = "admin\r\nFAKE_LOG=true\t\0end";
        var clean = TokenCrypto.SanitizeForLog(dirty);
        Assert.DoesNotContain('\r', clean);
        Assert.DoesNotContain('\n', clean);
        Assert.DoesNotContain('\0', clean);
    }
}
