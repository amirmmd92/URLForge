using System.Security.Cryptography;
using System.Text;

namespace URLForge.Security;

public interface IFieldEncryptionService
{
    string Encrypt(string plaintext, string purpose);
    string? Decrypt(string envelope, string purpose);
}

/// <summary>
/// Authenticated AES-256-GCM field encryption with random 96-bit nonces, 128-bit auth tags,
/// versioned envelopes (v1.&lt;nonce&gt;.&lt;tag&gt;.&lt;ciphertext&gt;), and AAD purpose binding.
/// </summary>
public sealed class FieldEncryptionService : IFieldEncryptionService
{
    private const string EnvelopeVersion = "v1";
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;

    private readonly IKeyRing _keyRing;

    public FieldEncryptionService(IKeyRing keyRing)
    {
        _keyRing = keyRing;
    }

    public string Encrypt(string plaintext, string purpose)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        var associatedData = Encoding.UTF8.GetBytes(purpose);
        var nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        var tag = new byte[TagSizeBytes];
        var ciphertext = new byte[plaintextBytes.Length];

        try
        {
            using var aesGcm = new AesGcm(_keyRing.EncryptionKey, TagSizeBytes);
            aesGcm.Encrypt(nonce, plaintextBytes, ciphertext, tag, associatedData);

            return string.Join(
                '.',
                EnvelopeVersion,
                PasswordHasher.Base64UrlEncode(nonce),
                PasswordHasher.Base64UrlEncode(tag),
                PasswordHasher.Base64UrlEncode(ciphertext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    public string? Decrypt(string envelope, string purpose)
    {
        if (string.IsNullOrWhiteSpace(envelope) || string.IsNullOrWhiteSpace(purpose))
        {
            return null;
        }

        var parts = envelope.Split('.');
        if (parts.Length != 4 || parts[0] != EnvelopeVersion)
        {
            return null;
        }

        byte[] nonce;
        byte[] tag;
        byte[] ciphertext;
        try
        {
            nonce = PasswordHasher.Base64UrlDecode(parts[1]);
            tag = PasswordHasher.Base64UrlDecode(parts[2]);
            ciphertext = PasswordHasher.Base64UrlDecode(parts[3]);
        }
        catch (FormatException)
        {
            return null;
        }

        if (nonce.Length != NonceSizeBytes || tag.Length != TagSizeBytes)
        {
            return null;
        }

        var associatedData = Encoding.UTF8.GetBytes(purpose);
        var plaintextBytes = new byte[ciphertext.Length];

        try
        {
            using var aesGcm = new AesGcm(_keyRing.EncryptionKey, TagSizeBytes);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintextBytes, associatedData);
            return Encoding.UTF8.GetString(plaintextBytes);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }
}
