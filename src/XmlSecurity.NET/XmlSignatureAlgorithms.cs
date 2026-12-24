using System.Security.Cryptography;
using System.Xml;

namespace XmlSecurity.NET;

/// <summary>Signature and digest method identifiers supported by the DOM engine.</summary>
public static class XmlSignatureAlgorithms
{
    private const string More = "http://www.w3.org/2001/04/xmldsig-more#";
    private const string More2007 = "http://www.w3.org/2007/05/xmldsig-more#";

    public const string Sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    public const string Sha384 = More + "sha384";
    public const string Sha512 = "http://www.w3.org/2001/04/xmlenc#sha512";
    public const string RsaSha256 = More + "rsa-sha256";
    public const string RsaSha384 = More + "rsa-sha384";
    public const string RsaSha512 = More + "rsa-sha512";
    public const string RsaPssSha256 = More2007 + "sha256-rsa-MGF1";
    public const string RsaPssSha384 = More2007 + "sha384-rsa-MGF1";
    public const string RsaPssSha512 = More2007 + "sha512-rsa-MGF1";
    public const string EcdsaSha256 = More + "ecdsa-sha256";
    public const string EcdsaSha384 = More + "ecdsa-sha384";
    public const string EcdsaSha512 = More + "ecdsa-sha512";
}

public static partial class DomXmlSignature
{
    internal static HashAlgorithmName ReadDigestAlgorithm(XmlElement method)
    {
        RequireChildren(method, Ds);
        return method.GetAttribute("Algorithm") switch
        {
            XmlSignatureAlgorithms.Sha256 => HashAlgorithmName.SHA256,
            XmlSignatureAlgorithms.Sha384 => HashAlgorithmName.SHA384,
            XmlSignatureAlgorithms.Sha512 => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("Unsupported XMLDSIG digest method.")
        };
    }

    internal static SignatureAlgorithm GetSignatureAlgorithm(string algorithm) => algorithm switch
    {
        XmlSignatureAlgorithms.RsaSha256 => new(HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        XmlSignatureAlgorithms.RsaSha384 => new(HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
        XmlSignatureAlgorithms.RsaSha512 => new(HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
        XmlSignatureAlgorithms.RsaPssSha256 => new(HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
        XmlSignatureAlgorithms.RsaPssSha384 => new(HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
        XmlSignatureAlgorithms.RsaPssSha512 => new(HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
        XmlSignatureAlgorithms.EcdsaSha256 => new(HashAlgorithmName.SHA256, null),
        XmlSignatureAlgorithms.EcdsaSha384 => new(HashAlgorithmName.SHA384, null),
        XmlSignatureAlgorithms.EcdsaSha512 => new(HashAlgorithmName.SHA512, null),
        _ => throw new CryptographicException("Unsupported XMLDSIG signature method.")
    };

    internal readonly record struct SignatureAlgorithm(HashAlgorithmName Hash, RSASignaturePadding? RsaPadding)
    {
        private const DSASignatureFormat EcdsaFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

        internal void ValidateKey(AsymmetricAlgorithm key)
        {
            bool valid = RsaPadding is null
                ? key is ECDsa { KeySize: >= 256 }
                : key is RSA { KeySize: >= 2048 };
            if (!valid)
                throw new CryptographicException("The selected key type or size is incompatible with the signature method.");
        }

        internal bool Verify(AsymmetricAlgorithm key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            ValidateKey(key);
            int fieldBytes = (key.KeySize + 7) / 8;
            return key switch
            {
                RSA rsa => signature.Length == fieldBytes && rsa.VerifyData(data, signature, Hash, RsaPadding!),
                ECDsa ecdsa => signature.Length == 2 * fieldBytes && ecdsa.VerifyData(data, signature, Hash, EcdsaFormat),
                _ => false
            };
        }

        internal byte[] Sign(AsymmetricAlgorithm key, ReadOnlySpan<byte> data)
        {
            ValidateKey(key);
            return key switch
            {
                RSA rsa => rsa.SignData(data, Hash, RsaPadding!),
                ECDsa ecdsa => ecdsa.SignData(data, Hash, EcdsaFormat),
                _ => throw new CryptographicException("Unsupported signing key type.")
            };
        }
    }
}
