using System.Security.Cryptography;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    /// <summary>Signs one or more caller-supplied octet sequences as a standalone XMLDSIG document.</summary>
    /// <remarks>Each key is a detached Reference URI. Keep the content unchanged during signing.</remarks>
    public static byte[] SignDetached(RSA signingKey, IReadOnlyDictionary<string, ReadOnlyMemory<byte>> detachedContent)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentNullException.ThrowIfNull(detachedContent);
        if (signingKey.KeySize < 2048)
            throw new CryptographicException("An RSA private key of at least 2048 bits is required.");

        var supplied = BindDetachedContent(detachedContent);
        if (supplied.Count == 0)
            throw new CryptographicException("At least one detached reference is required.");

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var signature = Add(document, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);
        foreach (string uri in supplied.Keys)
            WriteDigest(signature, AddDetachedReference(signedInfo, uri), supplied);

        XmlDomLimits.Validate(document);
        WriteSignatureValue(signingKey, signedInfo, canonicalization, Add(signature, "SignatureValue"));
        return Serialize(document);
    }

    internal static Dictionary<string, ReadOnlyMemory<byte>> BindDetachedContent(
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>> detachedContent)
    {
        var result = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal);
        long totalBytes = 0;
        foreach (var (uri, content) in detachedContent)
        {
            totalBytes += content.Length;
            if (result.Count == MaxReferences || totalBytes > MaxReferenceBytes)
                throw new CryptographicException("Supplied content exceeds the detached reference limits.");
            if (!IsDetachedUri(uri) || !result.TryAdd(uri, content))
                throw new CryptographicException("Expected a distinct detached URI without a fragment.");
        }
        return result;
    }

    internal static bool IsDetachedUri(string uri) =>
        uri.Length != 0 && !uri.Contains('#') && Uri.IsWellFormedUriString(uri, UriKind.RelativeOrAbsolute);

    private static byte[] GetDetachedOctets(string uri,
        Dictionary<string, ReadOnlyMemory<byte>>? detachedContent)
    {
        if (!IsDetachedUri(uri) || detachedContent is null || !detachedContent.TryGetValue(uri, out var supplied))
            throw new CryptographicException("Detached reference content was not supplied.");

        return supplied.ToArray();
    }
}
