using System.Security.Cryptography;
using System.Xml;
using System.Xml.XPath;
using XmlSecurity.NET.Transforms;

namespace XmlSecurity.NET;

/// <summary>A verified reference's URI and the exact octets supplied to its digest.</summary>
public sealed record VerifiedXmlReference(string Uri, ReadOnlyMemory<byte> CanonicalOctets)
{
    /// <summary>The exact bytes used to compute the reference digest, after any transforms.</summary>
    public ReadOnlyMemory<byte> DigestInput => CanonicalOctets;
}

/// <summary>Untrusted SignatureMethod and KeyInfo hints for a caller-supplied key resolver.</summary>
public sealed record XmlSignatureKeyRequest(string SignatureAlgorithm, XmlElement? KeyInfo);

/// <summary>Processes the supported XMLDSIG algorithms over an original XML DOM.</summary>
public static partial class DomXmlSignature
{
    internal const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    internal const string RsaSha256 = XmlSignatureAlgorithms.RsaSha256;
    internal const string Sha256 = XmlSignatureAlgorithms.Sha256;
    internal const string Sha512 = XmlSignatureAlgorithms.Sha512;
    internal const string Exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    internal const string Enveloped = Ds + "enveloped-signature";
    private const string Xml = "http://www.w3.org/XML/1998/namespace";
    private const string Xmlns = "http://www.w3.org/2000/xmlns/";
    private const int MaxReferences = 16;
    private const int MaxTransforms = 5;
    private const int MaxReferenceBytes = 16_000_000;

    /// <summary>Verifies the selected attached Signature using the supplied trusted RSA key.</summary>
    public static IReadOnlyList<VerifiedXmlReference>? Verify(XmlElement signature, RSA trustedKey) =>
        Verify(signature, (AsymmetricAlgorithm)trustedKey);

    /// <summary>Verifies direct references using caller-supplied bytes for detached URI references.</summary>
    public static IReadOnlyList<VerifiedXmlReference>? Verify(XmlElement signature, RSA trustedKey,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>> detachedContent)
    {
        ArgumentNullException.ThrowIfNull(detachedContent);
        return Verify(signature, (AsymmetricAlgorithm)trustedKey, detachedContent);
    }

    /// <summary>Verifies an attached Signature using the supplied trusted RSA or ECDSA key.</summary>
    /// <remarks>Keep the original whitespace and DOM unchanged during the call. Failure returns null.</remarks>
    public static IReadOnlyList<VerifiedXmlReference>? Verify(XmlElement signature, AsymmetricAlgorithm trustedKey,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null)
    {
        ArgumentNullException.ThrowIfNull(trustedKey);
        return VerifyWithContent(signature, trustedKey, detachedContent, keyResolver: null);
    }

    /// <summary>Verifies the selected Signature with a trusted key chosen by the resolver for this call.</summary>
    /// <remarks>
    /// The request contains untrusted hints. Keep the original DOM unchanged during the call.
    /// The resolver returns null for an unavailable key and retains ownership of any key it returns.
    /// </remarks>
    public static IReadOnlyList<VerifiedXmlReference>? VerifyWithKeyResolver(XmlElement signature,
        Func<XmlSignatureKeyRequest, AsymmetricAlgorithm?> keyResolver,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null)
    {
        ArgumentNullException.ThrowIfNull(keyResolver);
        return VerifyWithContent(signature, trustedKey: null, detachedContent, keyResolver);
    }

    private static IReadOnlyList<VerifiedXmlReference>? VerifyWithContent(XmlElement signature,
        AsymmetricAlgorithm? trustedKey, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent,
        Func<XmlSignatureKeyRequest, AsymmetricAlgorithm?>? keyResolver)
    {
        ArgumentNullException.ThrowIfNull(signature);

        try
        {
            var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
            return VerifyCore(signature, trustedKey, supplied, keyResolver).Select(reference =>
                new VerifiedXmlReference(reference.Element.GetAttribute("URI"), reference.Octets)).ToArray();
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }

    internal static ReferenceResult[] VerifyCore(XmlElement signature, AsymmetricAlgorithm? key,
        Dictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        Func<XmlSignatureKeyRequest, AsymmetricAlgorithm?>? keyResolver = null)
    {
        var references = AuthenticateSignedInfo(signature, key, keyResolver);
        // Evaluate declared transforms only after authenticating SignedInfo.
        var results = new ReferenceResult[references.Length];
        int totalBytes = 0;
        for (int i = 0; i < results.Length; i++)
        {
            var reference = ProcessReference(signature, references[i], detachedContent);
            byte[] expected = ReadBase64(reference.DigestValue);
            if (!CryptographicOperations.FixedTimeEquals(CryptographicOperations.HashData(reference.DigestAlgorithm, reference.Octets), expected))
                throw new CryptographicException("Reference digest verification failed.");
            totalBytes += reference.Octets.Length;
            CheckReferenceOutputSize(totalBytes);
            results[i] = reference;
        }

        return results;
    }

    private static XmlElement[] AuthenticateSignedInfo(XmlElement signature, AsymmetricAlgorithm? key,
        Func<XmlSignatureKeyRequest, AsymmetricAlgorithm?>? keyResolver = null)
    {
        var document = signature.OwnerDocument;
        if (!Is(signature, Ds, "Signature") || !Contains(document, signature))
            throw new CryptographicException("Expected an attached Signature.");
        XmlDomLimits.Validate(document, CheckNamespace);

        var elements = Elements(signature);
        if (elements.Length < 2 || !Is(elements[0], Ds, "SignedInfo") || !Is(elements[1], Ds, "SignatureValue"))
            throw new CryptographicException("Missing SignedInfo or SignatureValue.");
        int objectStart = elements.Length > 2 && Is(elements[2], Ds, "KeyInfo") ? 3 : 2;
        if (elements.Skip(objectStart).Any(element => !Is(element, Ds, "Object")))
            throw new CryptographicException("Unexpected Signature child.");

        var signedInfo = elements[0];
        var parts = Elements(signedInfo);
        if (parts.Length is < 3 or > (MaxReferences + 2) ||
            !Is(parts[0], Ds, "CanonicalizationMethod") || !Is(parts[1], Ds, "SignatureMethod") ||
            parts.Skip(2).Any(element => !Is(element, Ds, "Reference")))
            throw new CryptographicException("Unsupported SignedInfo structure.");
        RequireChildren(parts[1], Ds);
        string signatureMethod = parts[1].GetAttribute("Algorithm");
        var algorithm = GetSignatureAlgorithm(signatureMethod);
        byte[] signatureBytes = ReadBase64(elements[1]);
        byte[] canonicalSignedInfo = CanonicalizeSignatureElement(signedInfo, parts[0]);
        if (key is null)
        {
            // The resolver can inspect its isolated KeyInfo without modifying the live signature DOM.
            var keyInfo = objectStart == 3
                ? ProjectDocument(document, elements[2], omitSignature: null, inheritXmlAttributes: false).DocumentElement
                : null;
            key = keyResolver?.Invoke(new(signatureMethod, keyInfo))
                ?? throw new CryptographicException("The caller did not supply a trusted verification key.");
        }

        if (!algorithm.Verify(key, canonicalSignedInfo, signatureBytes))
            throw new CryptographicException("SignatureValue verification failed.");

        return parts[2..];
    }

    internal static ReferenceResult ProcessReference(XmlElement signature, XmlElement reference,
        Dictionary<string, ReadOnlyMemory<byte>>? detachedContent = null, XmlElement? implicitCanonicalizationMethod = null)
    {
        string uri = reference.GetAttributeNode("URI")?.Value
            ?? throw new CryptographicException("An explicit reference URI is required.");
        if (reference.GetAttribute("Type") == Ds + "Manifest")
            throw new CryptographicException("Manifest references are outside the supported profile.");

        var parts = RequireChildren(reference, Ds, Elements(reference).Length == 3
            ? ["Transforms", "DigestMethod", "DigestValue"]
            : ["DigestMethod", "DigestValue"]);
        var digestAlgorithm = ReadDigestAlgorithm(parts[^2]);
        XmlElement[] transforms = parts.Length == 3 ? Elements(parts[0]) : [];
        if (parts.Length == 3 && (transforms.Length is 0 or > MaxTransforms ||
            transforms.Any(element => !Is(element, Ds, "Transform"))))
            throw new CryptographicException("Unsupported reference transform sequence.");

        var document = signature.OwnerDocument;
        bool original = uri.Length == 0 || uri[0] == '#';
        XmlElement? target = original && uri.Length != 0 ? ResolveId(document, uri) : null;
        if (target is not null && Is(target, Ds, "Manifest"))
            throw new CryptographicException("Manifest references are outside the supported profile.");

        byte[]? octets = original ? null : GetDetachedOctets(uri, detachedContent);
        XmlElement? selectionRoot = target;
        IReadOnlyList<XPathNavigator>? input = null;
        IReadOnlyList<XPathNavigator>? selected = null;
        bool complete = true;
        bool omitsSignature = false;
        foreach (var transform in transforms)
        {
            string algorithm = transform.GetAttribute("Algorithm");
            if (algorithm == Base64Transform)
            {
                RequireAlgorithm(transform, Base64Transform);
                octets = octets is null ? DecodeBase64(GetSelection()) : DecodeBase64(octets);
                complete = omitsSignature = false;
                continue;
            }

            if (octets is not null)
            {
                if (algorithm == Enveloped)
                    throw new CryptographicException("The enveloped transform requires the original signature document.");
                document = LoadReferenceDocument(octets);
                original = false;
                selectionRoot = null;
                input = selected = null;
                octets = null;
            }

            if (algorithm is XPathFilter2.Algorithm or XPathTransform or Enveloped)
                selected = ApplyNodeFilter(signature, document, transform, GetSelection());
            else
                octets = CanonicalizeSelection(ReadCanonicalization(transform));
        }

        bool implicitCanonicalization = octets is null;
        octets ??= CanonicalizeSelection(implicitCanonicalizationMethod is null
            ? new(CanonicalXml10)
            : ReadCanonicalization(implicitCanonicalizationMethod));
        return new(reference, target, parts[^1], digestAlgorithm, octets, original && complete,
            original && target is null && omitsSignature, implicitCanonicalization);

        IReadOnlyList<XPathNavigator> GetSelection()
        {
            if (input is null)
            {
                var all = XPathFilter2.CreateDocumentNodeSet(document, includeComments: !original);
                input = selectionRoot is null
                    ? all
                    : all.Where(node => Contains(selectionRoot, XPathDomNode.From(node).Node)).ToArray();
            }
            return selected ?? input;
        }

        byte[] CanonicalizeSelection(Canonicalization canonicalization)
        {
            if (selected is null)
                return CanonicalizeComplete(document, selectionRoot, canonicalization, reference: original);

            complete = selected.Count == input!.Count;
            omitsSignature = original && !complete &&
                selected.All(node => !Contains(signature, XPathDomNode.From(node).Node)) &&
                selected.Count == input.Count(node => !Contains(signature, XPathDomNode.From(node).Node));

            if (selected.Count == 0)
                return [];
            if (canonicalization.Algorithm is CanonicalXml11.Algorithm or CanonicalXml11.AlgorithmWithComments)
                return CanonicalXml11.Canonicalize(document, selected, canonicalization.Algorithm);
            if (complete || omitsSignature)
                return CanonicalizeComplete(document, selectionRoot, canonicalization, reference: original,
                    omitSignature: omitsSignature ? signature : null);
            if (canonicalization.Algorithm is CanonicalXml10 or CanonicalXml10WithComments)
                return CanonicalXml11.Canonicalize10NodeSet(document, selected,
                    comments: !original && canonicalization.Algorithm == CanonicalXml10WithComments);
            return CanonicalXml11.CanonicalizeExclusiveNodeSet(document, selected, canonicalization.PrefixList,
                comments: !original && canonicalization.Algorithm == ExclusiveWithComments);
        }
    }

    internal static XmlDocument LoadDocument(Stream input)
    {
        using var reader = CreateDocumentReader(input);
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        XmlDomLimits.Validate(document, CheckNamespace);
        return document;
    }

    private static XmlDocument LoadReferenceDocument(byte[] octets)
    {
        CheckReferenceOutputSize(octets.Length);
        using var input = new MemoryStream(octets, writable: false);
        // Preflight depth and node counts before allocating a DOM. Both passes use the same safe reader settings.
        using (var reader = CreateDocumentReader(input))
        {
            int nodes = 1;
            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.EndElement)
                    nodes += 1 + reader.AttributeCount;
                if (reader.Depth >= XmlDomLimits.MaxDepth || nodes > XmlDomLimits.MaxNodes)
                    throw new CryptographicException("The reference XML exceeds the DOM depth or node limit.");
            }
        }

        input.Position = 0;
        return LoadDocument(input);
    }

    private static XmlReader CreateDocumentReader(Stream input) => XmlReader.Create(input, new XmlReaderSettings
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = XmlDomLimits.MaxCharacters
    });

    internal static void CheckReferenceOutputSize(long totalBytes)
    {
        if (totalBytes > MaxReferenceBytes)
            throw new CryptographicException("Reference output exceeds the signature byte limit.");
    }

    internal static bool IsVerificationFailure(Exception exception) =>
        exception is XmlException or CryptographicException or FormatException;

    private static void CheckNamespace(XmlNode node)
    {
        if (node is XmlAttribute { NamespaceURI: Xmlns } attribute && attribute.Value.Length != 0)
            CanonicalXmlBase.VerifyAbsoluteNamespaceUri(attribute.Value);
    }

    internal static XmlElement ResolveId(XmlDocument document, string uri)
    {
        if (uri.Length < 2 || uri[0] != '#')
            throw new CryptographicException("Expected a same-document shortname reference.");

        string id = XmlConvert.VerifyNCName(uri[1..]);
        XmlElement? match = null;
        foreach (XmlElement element in document.GetElementsByTagName("*"))
        {
            foreach (XmlAttribute attribute in element.Attributes)
            {
                if (!IsIdAttribute(attribute.LocalName, attribute.NamespaceURI) || attribute.Value != id)
                    continue;
                if (match is not null)
                    throw new CryptographicException("The same-document ID is ambiguous.");
                match = element;
            }
        }

        return match ?? throw new CryptographicException("The same-document ID was not found.");
    }

    private static bool IsIdAttribute(string localName, string namespaceUri) => namespaceUri switch
    {
        "" => localName is "Id" or "ID" or "id",
        Xml => localName == "id",
        _ => false
    };

    internal static bool Contains(XmlNode scope, XmlNode node)
    {
        XmlNode? current = node is XmlAttribute attribute ? attribute.OwnerElement : node;
        for (; current is not null; current = current.ParentNode)
        {
            if (ReferenceEquals(current, scope))
                return true;
        }

        return false;
    }

    internal static bool Is(XmlElement element, string namespaceUri, string localName) =>
        element.NamespaceURI == namespaceUri && element.LocalName == localName;

    internal static XmlElement[] Elements(XmlElement parent)
    {
        var elements = new List<XmlElement>();
        foreach (XmlNode node in parent.ChildNodes)
        {
            if (node is XmlElement element)
                elements.Add(element);
            else if (node.NodeType is not (XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace or XmlNodeType.Comment))
                throw new CryptographicException("Unexpected XML signature element content.");
        }
        return elements.ToArray();
    }

    internal static XmlElement[] RequireChildren(XmlElement parent, string namespaceUri, params string[] names)
    {
        var elements = Elements(parent);
        if (elements.Length != names.Length)
            throw new CryptographicException("Unexpected XML signature element count.");
        for (int i = 0; i < names.Length; i++)
        {
            if (!Is(elements[i], namespaceUri, names[i]))
                throw new CryptographicException("Unexpected XML signature element.");
        }
        return elements;
    }

    internal static void RequireAlgorithm(XmlElement element, string algorithm)
    {
        if (element.GetAttribute("Algorithm") != algorithm)
            throw new CryptographicException("Unsupported XML signature algorithm.");
        RequireChildren(element, Ds);
    }

    internal static byte[] ReadBase64(XmlElement element)
    {
        foreach (XmlNode child in element.ChildNodes)
        {
            if (child.NodeType is not (XmlNodeType.Text or XmlNodeType.CDATA or
                XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace or XmlNodeType.Comment))
                throw new CryptographicException("Unexpected XML signature base64 content.");
        }
        return Convert.FromBase64String(element.InnerText);
    }

    internal sealed record ReferenceResult(
        XmlElement Element, XmlElement? Target, XmlElement DigestValue, HashAlgorithmName DigestAlgorithm, byte[] Octets,
        bool Complete, bool WholeDocumentWithoutSignature, bool ImplicitCanonicalization);
}
