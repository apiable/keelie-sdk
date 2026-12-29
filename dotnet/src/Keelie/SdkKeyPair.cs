using System.Security.Cryptography;
using System.Text;

namespace Keelie;

/// <summary>Sign in with a key pair, with no client secret. keelie holds the public key only.</summary>
/// <remarks>
/// Each token mint signs a new assertion with your private key (<c>private_key_jwt</c>, RFC 7523). It
/// is valid for 60 seconds.
/// </remarks>
public sealed class SdkKeyPair
{
    private const int LifetimeSeconds = 60;

    private readonly AsymmetricAlgorithm _key;
    private readonly string _algorithm;
    private readonly string _audience;
    private readonly string _keyId;
    // Neither ECDsa nor RSA promises that two threads can sign with one object.
    private readonly object _gate = new();

    /// <summary>A key pair to sign in with.</summary>
    /// <param name="privateKeyPem">The private key as PEM text: EC P-256, or RSA of 2048 bits or more.</param>
    /// <param name="audience">The <c>issuer</c> of the realm of the token URL, as its discovery document names it.</param>
    /// <param name="keyId">The <c>kid</c> of the public key you gave keelie.</param>
    /// <exception cref="ArgumentException">The key is of another kind, or a value is empty.</exception>
    public SdkKeyPair(string privateKeyPem, string audience, string keyId = "k1")
    {
        ArgumentException.ThrowIfNullOrEmpty(privateKeyPem);
        ArgumentException.ThrowIfNullOrEmpty(audience);
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        (_key, _algorithm) = Load(privateKeyPem);
        _audience = audience;
        _keyId = keyId;
    }

    /// <summary>A newly signed assertion that <paramref name="clientId"/> is the client. The issuer refuses one it has seen.</summary>
    internal string Assertion(string clientId)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var header = Compat.WriteJson(writer =>
        {
            writer.WriteString("alg", _algorithm);
            writer.WriteString("kid", _keyId);
            writer.WriteString("typ", "JWT");
        });
        var claims = Compat.WriteJson(writer =>
        {
            writer.WriteString("iss", clientId);
            writer.WriteString("sub", clientId);
            writer.WriteString("aud", _audience);
            writer.WriteString("jti", Guid.NewGuid().ToString("D"));
            writer.WriteNumber("iat", now);
            writer.WriteNumber("exp", now + LifetimeSeconds);
        });
        var input = $"{Encode(Encoding.UTF8.GetBytes(header))}.{Encode(Encoding.UTF8.GetBytes(claims))}";
        var bytes = Encoding.ASCII.GetBytes(input);
        byte[] signature;
        lock (_gate)
        {
            // ECDsa writes r and s, 32 bytes each, as a JWT carries them.
            signature = _key is ECDsa ec
                ? ec.SignData(bytes, HashAlgorithmName.SHA256)
                : ((RSA)_key).SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        return $"{input}.{Encode(signature)}";
    }

    private static (AsymmetricAlgorithm Key, string Algorithm) Load(string pem)
    {
        var ec = ECDsa.Create();
        if (Import(ec, pem))
        {
            if (HasPrivateKey(() => ec.ExportParameters(true).D) && ec.ExportParameters(false).Curve.Oid is { } curve
                && (curve.Value == "1.2.840.10045.3.1.7" || curve.FriendlyName is "nistP256" or "ECDSA_P256"))
            {
                return (ec, "ES256");
            }
            ec.Dispose();
            throw WrongKind();
        }
        ec.Dispose();
        var rsa = RSA.Create();
        if (Import(rsa, pem))
        {
            if (HasPrivateKey(() => rsa.ExportParameters(true).D) && rsa.KeySize >= 2048)
            {
                return (rsa, "RS256");
            }
            rsa.Dispose();
            throw WrongKind();
        }
        rsa.Dispose();
        throw new ArgumentException("not a private key in PEM: EC P-256, or RSA of 2048 bits or more", "privateKeyPem");
    }

    private static ArgumentException WrongKind() =>
        new("the key must be a private key: EC P-256, or RSA of 2048 bits or more", "privateKeyPem");

    // The errors of these two are dropped: they could quote what they were given.
    private static bool Import(AsymmetricAlgorithm key, string pem)
    {
        try
        {
            key.ImportFromPem(pem);
            return true;
        }
        catch (Exception error) when (error is ArgumentException or CryptographicException)
        {
            return false;
        }
    }

    private static bool HasPrivateKey(Func<byte[]?> read)
    {
        try
        {
            return read() is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
