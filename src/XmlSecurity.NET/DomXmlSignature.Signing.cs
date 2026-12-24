using System.Security.Cryptography;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

/// <summary>An XMLDSIG XPath 1.0 expression and its optional prefix bindings.</summary>
public sealed record XmlSignatureXPath(string Expression, IReadOnlyDictionary<string, string>? Namespaces = null);

/// <summary>An explicit XMLDSIG transform URI and its optional parameters.</summary>
public sealed record XmlSignatureTransform(string Algorithm, XmlSignatureXPath? XPath = null)
{
    /// <summary>The optional InclusiveNamespaces parameter for Exclusive C14N.</summary>
    public string? InclusivePrefixList { get; init; }
}

/// <summary>A direct reference with optional XPath 1.0 filtering and Base64 decoding.</summary>
public sealed record XmlSignatureReference(string Uri, XmlSignatureXPath? XPath = null, bool DecodeBase64 = false)
{
    /// <summary>
    /// Overrides the default transform chain when supplied. An empty list emits no Transforms element.
    /// </summary>
    public IReadOnlyList<XmlSignatureTransform>? Transforms { get; init; }

    /// <summary>The reference digest method, which defaults to SHA-256.</summary>
    public string DigestAlgorithm { get; init; } = XmlSignatureAlgorithms.Sha256;
}

/// <summary>Signature method and optional KeyName hint to emit in KeyInfo.</summary>
public sealed record XmlSignatureSigningOptions(string SignatureAlgorithm = XmlSignatureAlgorithms.RsaSha256,
    string? KeyName = null);

public static partial class DomXmlSignature
{
    /// <summary>Appends an XMLDSIG Signature to an unsigned document and returns UTF-8 XML.</summary>
    /// <remarks>
    /// Same-document references finish with C14N 1.1 without comments or Base64 decoding.
    /// Explicit transform lists use the supplied order and enable implicit C14N 1.0 for terminal node-sets.
    /// Detached references use caller-supplied bytes and may be parsed as XML by a transform. The input stream stays open.
    /// </remarks>
    public static byte[] SignReferences(Stream input, RSA signingKey, IReadOnlyList<XmlSignatureReference> references,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null) =>
        SignReferences(input, signingKey, references, detachedContent, new XmlSignatureSigningOptions());

    /// <summary>Signs the requested references with the selected RSA or ECDSA signature method.</summary>
    public static byte[] SignReferences(Stream input, AsymmetricAlgorithm signingKey,
        IReadOnlyList<XmlSignatureReference> references,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent, XmlSignatureSigningOptions signingOptions)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentNullException.ThrowIfNull(references);
        ArgumentNullException.ThrowIfNull(signingOptions);
        GetSignatureAlgorithm(signingOptions.SignatureAlgorithm).ValidateKey(signingKey);
        if (references.Count is < 1 or > MaxReferences)
            throw new CryptographicException("Expected between one and 16 references.");

        var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
        var document = LoadDocument(input);
        if (document.DocumentElement is not { } root || document.GetElementsByTagName("Signature", Ds).Count != 0)
            throw new CryptographicException("Expected an unsigned document.");

        var signature = Add(root, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", signingOptions.SignatureAlgorithm);
        foreach (var options in references)
        {
            ArgumentNullException.ThrowIfNull(options);
            ArgumentNullException.ThrowIfNull(options.Uri);
            var reference = Add(signedInfo, "Reference");
            reference.SetAttribute("URI", options.Uri);
            if (options.Transforms is { } chain)
            {
                if (options.XPath is not null || options.DecodeBase64)
                    throw new CryptographicException("An explicit chain cannot be combined with default transform options.");
                AddExplicitTransforms(reference, chain);
            }
            else if (options.Uri.Length == 0 || options.Uri[0] == '#')
            {
                var target = options.Uri.Length == 0 ? root : ResolveId(document, options.Uri);
                var transforms = Add(reference, "Transforms");
                if (options.XPath is { } xpath)
                    AddXPathParameter(transforms, xpath);
                else if (Contains(target, signature))
                    AddAlgorithm(transforms, "Transform", Enveloped);
                AddAlgorithm(transforms, "Transform", options.DecodeBase64 ? Base64Transform : CanonicalXml11.Algorithm);
            }
            else if (options.XPath is not null || options.DecodeBase64)
            {
                var transforms = Add(reference, "Transforms");
                if (options.XPath is { } xpath)
                    AddXPathParameter(transforms, xpath);
                AddAlgorithm(transforms, "Transform", options.DecodeBase64 ? Base64Transform : CanonicalXml11.Algorithm);
            }
            AddAlgorithm(reference, "DigestMethod", options.DigestAlgorithm);
            Add(reference, "DigestValue");
        }

        var signatureValue = Add(signature, "SignatureValue");
        if (signingOptions.KeyName is { } keyName)
            Add(Add(signature, "KeyInfo"), "KeyName").InnerText = keyName;

        XmlDomLimits.Validate(document);
        WriteReferenceDigests(signature, signedInfo, supplied);
        WriteSignatureValue(signingKey, signedInfo, canonicalization, signatureValue, signingOptions.SignatureAlgorithm);
        byte[] serialized = Serialize(document);

        // A caller-authored XPath can depend on SignatureValue or other mutable signature fields.
        // Confirm that the completed, serialized document still verifies before returning it.
        using var signed = new MemoryStream(serialized, writable: false);
        var completed = LoadDocument(signed);
        VerifyCore((XmlElement)completed.GetElementsByTagName("Signature", Ds)[0]!, signingKey, supplied);
        return serialized;
    }

    private static void AddExplicitTransforms(XmlElement reference, IReadOnlyList<XmlSignatureTransform> chain)
    {
        if (chain.Count > MaxTransforms)
            throw new CryptographicException("Too many reference transforms.");
        if (chain.Count == 0)
            return;

        var transforms = Add(reference, "Transforms");
        foreach (var transform in chain)
        {
            ArgumentNullException.ThrowIfNull(transform);
            ArgumentNullException.ThrowIfNull(transform.Algorithm);
            if (transform.Algorithm == XPathTransform && transform.XPath is { } xpath && transform.InclusivePrefixList is null)
            {
                AddXPathParameter(transforms, xpath);
                continue;
            }

            if (transform.XPath is not null || transform.Algorithm == XPathTransform)
                throw new CryptographicException("XPath parameters require an XPath 1.0 transform.");
            var element = AddAlgorithm(transforms, "Transform", transform.Algorithm);
            if (transform.InclusivePrefixList is { } prefixList)
            {
                if (transform.Algorithm is not (Exclusive or ExclusiveWithComments))
                    throw new CryptographicException("InclusiveNamespaces requires Exclusive C14N.");
                AddInclusiveNamespaces(element, prefixList);
            }
        }
    }

    private static void AddXPathParameter(XmlElement transforms, XmlSignatureXPath xpath)
    {
        ArgumentNullException.ThrowIfNull(xpath.Expression);
        if (string.IsNullOrWhiteSpace(xpath.Expression) || xpath.Expression.Length > MaxXPathExpressionLength)
            throw new CryptographicException("Invalid XPath expression length.");

        var transform = AddAlgorithm(transforms, "Transform", XPathTransform);
        var parameter = transform.OwnerDocument.CreateElement("XPath", Ds);
        parameter.SetAttribute("xmlns", Xmlns, Ds);
        if (xpath.Namespaces is { } namespaces)
        {
            foreach (var (prefix, ns) in namespaces)
            {
                XmlConvert.VerifyNCName(prefix);
                CanonicalXmlBase.VerifyAbsoluteNamespaceUri(ns);
                Declare(parameter, prefix, ns);
            }
        }
        parameter.InnerText = xpath.Expression;
        transform.AppendChild(parameter);
    }
}
