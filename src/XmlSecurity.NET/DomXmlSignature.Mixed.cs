using System.Security.Cryptography;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    /// <summary>
    /// Appends a Signature to the document element covering the specified same-document URIs and detached bytes.
    /// Returns UTF-8 XML. The input stream remains open.
    /// </summary>
    /// <remarks>
    /// Same-document references use Canonical XML 1.0 and exclude the new Signature when it is inside
    /// the reference. SignedInfo uses Exclusive C14N with the optional XML whitespace-separated PrefixList.
    /// Keep the detached content unchanged during the call.
    /// </remarks>
    public static byte[] SignMixed(Stream input, RSA signingKey, IReadOnlyList<string> sameDocumentUris,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>> detachedContent, string? inclusivePrefixList = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentNullException.ThrowIfNull(sameDocumentUris);
        ArgumentNullException.ThrowIfNull(detachedContent);
        if (signingKey.KeySize < 2048)
            throw new CryptographicException("An RSA private key of at least 2048 bits is required.");

        var supplied = BindDetachedContent(detachedContent);
        if (sameDocumentUris.Count == 0 || supplied.Count == 0 || sameDocumentUris.Count > MaxReferences - supplied.Count)
            throw new CryptographicException("Mixed signing requires at least one reference of each kind and at most 16 total.");

        var document = LoadDocument(input);
        if (document.DocumentElement is not { } root || document.GetElementsByTagName("Signature", Ds).Count != 0)
            throw new CryptographicException("Expected an unsigned document.");

        var signature = Add(root, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        if (inclusivePrefixList is not null)
        {
            AddInclusiveNamespaces(canonicalization, inclusivePrefixList);
            ReadCanonicalization(canonicalization);
        }
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);

        foreach (string uri in sameDocumentUris)
        {
            ArgumentNullException.ThrowIfNull(uri);
            var target = uri.Length == 0 ? root : ResolveId(document, uri);
            var reference = Add(signedInfo, "Reference");
            reference.SetAttribute("URI", uri);
            var transforms = Add(reference, "Transforms");
            if (Contains(target, signature))
                AddAlgorithm(transforms, "Transform", Enveloped);
            AddAlgorithm(transforms, "Transform", CanonicalXml10);
            AddAlgorithm(reference, "DigestMethod", Sha256);
            Add(reference, "DigestValue");
        }
        foreach (string uri in supplied.Keys)
            AddDetachedReference(signedInfo, uri);

        XmlDomLimits.Validate(document);
        WriteReferenceDigests(signature, signedInfo, supplied);
        WriteSignatureValue(signingKey, signedInfo, canonicalization, Add(signature, "SignatureValue"));
        XmlDomLimits.Validate(document);
        return Serialize(document);
    }
}
