using URLForge.Security;
using Xunit;

namespace URLForge.Tests;

public class PasswordHasherTests
{
    [Fact]
    public void HashAndVerify_ValidPassword_SucceedsAndUsesStructuredFormat()
    {
        var hasher = PasswordHasher.CreateWithIterations(100_000);
        var hash = hasher.HashPassword("Strong!Passphrase92");

        Assert.StartsWith("$pbkdf2-sha512$v=1$i=100000$", hash);
        Assert.True(hasher.VerifyPassword("Strong!Passphrase92", hash));
        Assert.False(hasher.VerifyPassword("Wrong!Passphrase92", hash));
    }

    [Fact]
    public void HashPassword_GeneratesUniqueSalts()
    {
        var hasher = PasswordHasher.CreateWithIterations(100_000);
        var h1 = hasher.HashPassword("CorrectHorseBattery1!");
        var h2 = hasher.HashPassword("CorrectHorseBattery1!");

        Assert.NotEqual(h1, h2);
    }

    [Fact]
    public void VerifyPassword_TamperedOrLegacyHash_ReturnsFalse()
    {
        var hasher = PasswordHasher.CreateWithIterations(100_000);
        var valid = hasher.HashPassword("SafePass#2026");
        var tampered = valid[..^2] + (valid.EndsWith("AA") ? "BB" : "AA");

        Assert.False(hasher.VerifyPassword("SafePass#2026", tampered));
        Assert.False(hasher.VerifyPassword("SafePass#2026", "$2a$11$legacybcrypthash"));
        Assert.False(hasher.VerifyPassword(new string('x', 200), valid));
    }

    [Fact]
    public void NeedsRehash_DetectsLowerIterations()
    {
        var weak = PasswordHasher.CreateWithIterations(100_000);
        var strong = PasswordHasher.CreateWithIterations(200_000);

        var hash = weak.HashPassword("MySecure!Key123");
        Assert.True(strong.NeedsRehash(hash));
        Assert.False(weak.NeedsRehash(hash));
    }

    [Theory]
    [InlineData("alice", "alice@example.com", "short1!", false)]
    [InlineData("alice", "alice@example.com", "password123", false)]
    [InlineData("alice", "alice@example.com", "alllowercaseletters", true)] // 19-char passphrase allowed
    [InlineData("alice", "alice@example.com", "AllLettersNoNum", false)]
    [InlineData("alice", "alice@example.com", "alice!2026Strong", false)]
    [InlineData("alice", "alice@example.com", "Tr0ub4dor&3", true)]
    public void ValidatePasswordPolicy_EnforcesRules(string username, string email, string password, bool expected)
    {
        var hasher = PasswordHasher.CreateWithIterations(100_000);
        var (isValid, _) = hasher.ValidatePasswordPolicy(username, email, password);
        Assert.Equal(expected, isValid);
    }
}
