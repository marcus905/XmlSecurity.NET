using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;
using static XmlSecurity.NET.SameDocumentVerifier;

namespace XmlSecurity.NET;

/// <summary>Embedded validation material as encoded in the signature, with no trust decision.</summary>
public sealed record XadesValidationMaterial(
    IReadOnlyList<ReadOnlyMemory<byte>> Certificates,
    IReadOnlyList<ReadOnlyMemory<byte>> CertificateRevocationLists,
    IReadOnlyList<ReadOnlyMemory<byte>> OcspResponses);

/// <summary>An RFC 3161 token and the unverified time and imprint declared by it.</summary>
public sealed record XadesTimestampToken(
    ReadOnlyMemory<byte> EncodedToken, DateTimeOffset ClaimedTime, string HashAlgorithmOid,
    ReadOnlyMemory<byte> MessageImprint);

/// <summary>A SignatureTimeStamp container in document order, with the canonicalization URI if declared.</summary>
public sealed record XadesSignatureTimestamp(
    string? Id, string? CanonicalizationAlgorithm, IReadOnlyList<XadesTimestampToken> Tokens);

/// <summary>Material in a TimeStampValidationData container, with an optional structural timestamp association.</summary>
/// <param name="TimestampIndex">Index in SignatureTimestamps, or null if no supported association was found.</param>
/// <param name="DeclaredUri">The original URI hint, if present. It is never dereferenced externally.</param>
/// <param name="Material">Untrusted certificates and revocation material carried by this container.</param>
public sealed record XadesTimestampValidationMaterial(int? TimestampIndex, string? DeclaredUri, XadesValidationMaterial Material);

/// <summary>One archive timestamp and optional validation material placed after it.</summary>
public sealed record XadesArchiveTimestamp(
    string? Id, string? CanonicalizationAlgorithm, IReadOnlyList<XadesTimestampToken> Tokens,
    XadesValidationMaterial? ValidationData);

/// <summary>Embedded long-term evidence scoped to one structurally identified XAdES signature.</summary>
public sealed record XadesLongTermEvidence(
    string SignatureId, IReadOnlyList<XadesSignatureTimestamp> SignatureTimestamps,
    XadesValidationMaterial SignatureValidationData, IReadOnlyList<XadesTimestampValidationMaterial> TimestampValidationData)
{
    /// <summary>The first archive timestamp, when present in the supported layout.</summary>
    public XadesArchiveTimestamp? ArchiveTimestamp { get; init; }

    /// <summary>The archive timestamps and any adjacent TSA validation data in document order.</summary>
    public IReadOnlyList<XadesArchiveTimestamp> ArchiveTimestamps { get; init; } = [];
}

/// <summary>Reads the supported XAdES long-term evidence structures.</summary>
public static class XadesEvidenceReader
{
    internal const string Xades141 = "http://uri.etsi.org/01903/v1.4.1#";
    private const string BasicOcspResponseOid = "1.3.6.1.5.5.7.48.1.1";
    private const int MaxEvidenceItems = 64;
    private const int MaxItemBytes = 256_000;
    private const int MaxEvidenceBytes = 512_000;

    /// <summary>Returns embedded evidence, or null when it is absent, malformed, or outside this reader's profile.</summary>
    /// <remarks>
    /// Reads one signature and leaves the stream open. This method checks structural associations and parses
    /// embedded values. The XML signature, timestamp imprint, revocation status and trust are unverified.
    /// </remarks>
    public static XadesLongTermEvidence? ReadLongTermEvidence(Stream input)
    {
        ArgumentNullException.ThrowIfNull(input);
        try
        {
            var (signatureId, _, properties) = ReadSignatureContext(input);
            return ReadEvidence(signatureId, properties);
        }
        catch (Exception exception) when (IsVerificationFailure(exception) || exception is AsnContentException)
        {
            return null;
        }
    }

    internal static (string SignatureId, XmlElement SignatureValue, XmlElement[] UnsignedProperties)
        ReadSignatureContext(Stream input) => ReadSignatureContext(ReadSingleSignature(input));

    internal static (string SignatureId, XmlElement SignatureValue, XmlElement[] UnsignedProperties)
        ReadSignatureContext(XmlElement signature)
    {
        var signatureParts = Elements(signature);
        if (signatureParts.Length < 3 || !Is(signatureParts[0], Ds, "SignedInfo") ||
            !Is(signatureParts[1], Ds, "SignatureValue") ||
            signatureParts.Skip(2).Any(part => Is(part, Ds, "SignatureValue")))
            throw new CryptographicException("Expected one SignedInfo and SignatureValue before the qualifying block.");

        var qualifying = signatureParts.Where(part => Is(part, Ds, "Object"))
            .SelectMany(part => part.ChildNodes.OfType<XmlElement>())
            .Where(part => Is(part, Xades, "QualifyingProperties")).ToArray();
        if (qualifying.Length != 1)
            throw new CryptographicException("Expected one directly incorporated QualifyingProperties block.");
        string target = qualifying[0].GetAttribute("Target");
        if (!ReferenceEquals(ResolveId(signature.OwnerDocument, target), signature))
            throw new CryptographicException("QualifyingProperties targets another element.");
        var properties = RequireChildren(qualifying[0], Xades, "SignedProperties", "UnsignedProperties");
        var propertyRefs = Elements(signatureParts[0]).Where(part => Is(part, Ds, "Reference") &&
            part.GetAttribute("Type") == SignedPropertiesType).ToArray();
        if (propertyRefs.Length != 1 ||
            !ReferenceEquals(ResolveId(signature.OwnerDocument, propertyRefs[0].GetAttribute("URI")), properties[0]))
            throw new CryptographicException("Expected one reference to the associated SignedProperties.");

        var unsigned = RequireChildren(properties[1], Xades, "UnsignedSignatureProperties")[0];
        return (target[1..], signatureParts[1], Elements(unsigned));
    }

    internal static XadesLongTermEvidence? ReadEvidence(string signatureId, XmlElement[] properties,
        bool inspectUnverifiedArchiveTokens = false)
    {
        var timestamps = new List<XadesSignatureTimestamp>();
        var timestampIndices = new Dictionary<XmlElement, int>(ReferenceEqualityComparer.Instance);
        var read = new BoundedEvidenceValues();
        int archiveIndex = Array.FindIndex(properties, property => Is(property, Xades141, "ArchiveTimeStamp"));
        var archives = new List<XadesArchiveTimestamp>();
        if (archiveIndex >= 0)
        {
            for (int i = archiveIndex; i < properties.Length; i++)
            {
                if (!Is(properties[i], Xades141, "ArchiveTimeStamp"))
                    return null;
                var timestamp = read.ReadTimestamp(properties[i], inspectUnverifiedArchiveTokens).Evidence;
                XadesValidationMaterial? material = null;
                if (i + 1 < properties.Length && Is(properties[i + 1], Xades141, "TimeStampValidationData"))
                {
                    material = read.ReadMaterial(Elements(properties[++i]));
                    if (IsEmpty(material))
                        return null;
                }
                archives.Add(new(timestamp.Id, timestamp.CanonicalizationAlgorithm, timestamp.Tokens, material));
            }
            properties = properties[..archiveIndex];
        }
        foreach (var property in properties.Where(property => Is(property, Xades, "SignatureTimeStamp")))
        {
            timestampIndices.Add(property, timestamps.Count);
            timestamps.Add(read.ReadTimestamp(property).Evidence);
        }
        if (timestamps.Count == 0)
            return null;

        var timestampMaterial = new List<XadesTimestampValidationMaterial>();
        var signatureMaterialElements = new List<XmlElement>();
        for (int i = 0; i < properties.Length; i++)
        {
            var property = properties[i];
            if (timestampIndices.ContainsKey(property))
                continue;
            if (Is(property, Xades, "CertificateValues") || Is(property, Xades, "RevocationValues"))
            {
                signatureMaterialElements.Add(property);
                continue;
            }
            if (!Is(property, Xades141, "TimeStampValidationData"))
                return null;

            string? hint = property.GetAttributeNode("URI")?.Value;
            int? index = null;
            if (i > 0 && timestampIndices.TryGetValue(properties[i - 1], out int preceding))
            {
                index = preceding;
            }
            else if (hint is { Length: > 1 } && hint[0] == '#')
            {
                foreach (int position in timestampIndices.Values)
                    if (hint.AsSpan(1).SequenceEqual(timestamps[position].Id.AsSpan()))
                    {
                        index = position;
                        break;
                    }
            }
            var material = read.ReadMaterial(Elements(property));
            if (IsEmpty(material))
                return null;
            timestampMaterial.Add(new(index, hint, material));
        }

        var signatureMaterial = read.ReadMaterial(signatureMaterialElements);
        if (IsEmpty(signatureMaterial) && timestampMaterial.Count == 0)
            return null;
        return new(signatureId, timestamps.AsReadOnly(), signatureMaterial, timestampMaterial.AsReadOnly())
        {
            ArchiveTimestamp = archives.FirstOrDefault(),
            ArchiveTimestamps = archives.AsReadOnly()
        };
    }

    internal static bool IsEmpty(XadesValidationMaterial material) =>
        material.Certificates.Count == 0 && material.CertificateRevocationLists.Count == 0 &&
        material.OcspResponses.Count == 0;

    internal sealed class BoundedEvidenceValues
    {
        private int count;
        private int totalBytes;

        internal (XadesSignatureTimestamp Evidence, XmlElement? Canonicalization, List<Rfc3161TimestampToken?> ParsedTokens)
            ReadTimestamp(XmlElement timestamp, bool inspectUnverifiedTokens = false)
        {
            string? id = timestamp.GetAttributeNode("Id")?.Value;
            if (id is not null && !ReferenceEquals(ResolveId(timestamp.OwnerDocument, "#" + id), timestamp))
                throw new CryptographicException("Invalid signature timestamp ID.");

            var elements = Elements(timestamp);
            int start = 0;
            XmlElement? method = null;
            string? canonicalization = null;
            if (elements.Length != 0 && Is(elements[0], Ds, "CanonicalizationMethod"))
            {
                method = elements[0];
                Elements(method);
                canonicalization = method.GetAttribute("Algorithm");
                if (!Uri.IsWellFormedUriString(canonicalization, UriKind.Absolute))
                    throw new CryptographicException("Invalid timestamp canonicalization URI.");
                start = 1;
            }
            if (start == elements.Length)
                throw new CryptographicException("Missing encapsulated timestamp.");

            var tokens = new List<XadesTimestampToken>();
            var parsedTokens = new List<Rfc3161TimestampToken?>();
            foreach (var element in elements.AsSpan(start))
            {
                var bytes = ReadValue(element, "EncapsulatedTimeStamp");
                Rfc3161TimestampTokenInfo info;
                if (Rfc3161TimestampToken.TryDecode(bytes, out var token, out int consumed) && consumed == bytes.Length)
                {
                    info = token.TokenInfo;
                }
                else if (inspectUnverifiedTokens)
                {
                    // The runtime's token decoder can reject a bad signature when a signer certificate is
                    // embedded. Read only the encapsulated TSTInfo so the imprint still has its own result.
                    token = null;
                    info = ReadUnverifiedTimestampInfo(bytes);
                }
                else
                {
                    throw new CryptographicException("Invalid encapsulated RFC 3161 token.");
                }
                parsedTokens.Add(token);
                tokens.Add(new(bytes, info.Timestamp, info.HashAlgorithmId.Value!, info.GetMessageHash().ToArray()));
            }
            return (new(id, canonicalization, tokens.AsReadOnly()), method, parsedTokens);
        }

        private static Rfc3161TimestampTokenInfo ReadUnverifiedTimestampInfo(byte[] bytes)
        {
            var envelope = new AsnReader(bytes, AsnEncodingRules.BER);
            envelope.ReadSequence();
            envelope.ThrowIfNotEmpty();
            var cms = new SignedCms();
            cms.Decode(bytes);
            var content = cms.ContentInfo;
            if (cms.Detached || cms.SignerInfos.Count != 1 || content.ContentType.Value != "1.2.840.113549.1.9.16.1.4" ||
                !Rfc3161TimestampTokenInfo.TryDecode(content.Content, out var info, out int consumed) ||
                consumed != content.Content.Length)
                throw new CryptographicException("Invalid encapsulated RFC 3161 timestamp information.");
            return info;
        }

        internal XadesValidationMaterial ReadMaterial(IReadOnlyList<XmlElement> elements)
        {
            var certificates = new List<ReadOnlyMemory<byte>>();
            var crls = new List<ReadOnlyMemory<byte>>();
            var ocsp = new List<ReadOnlyMemory<byte>>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var element in elements)
            {
                if (element.NamespaceURI != Xades || !seen.Add(element.LocalName))
                    throw new CryptographicException("Ambiguous validation material container.");
                if (element.LocalName == "CertificateValues")
                {
                    foreach (var child in Elements(element))
                    {
                        var bytes = ReadValue(child, "EncapsulatedX509Certificate");
                        ReadSignedEnvelope(bytes);
                        using var certificate = X509CertificateLoader.LoadCertificate(bytes);
                        certificates.Add(bytes);
                    }
                }
                else if (element.LocalName == "RevocationValues")
                {
                    ReadRevocations(element, crls, ocsp);
                }
                else
                {
                    throw new CryptographicException("Unsupported validation material container.");
                }
            }
            return new(certificates.AsReadOnly(), crls.AsReadOnly(), ocsp.AsReadOnly());
        }

        private void ReadRevocations(XmlElement revocations, List<ReadOnlyMemory<byte>> crls, List<ReadOnlyMemory<byte>> ocsp)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var group in Elements(revocations))
            {
                if (group.NamespaceURI != Xades || group.LocalName is not ("CRLValues" or "OCSPValues") ||
                    !seen.Add(group.LocalName))
                    throw new CryptographicException("Ambiguous revocation material container.");
                foreach (var child in Elements(group))
                {
                    if (group.LocalName == "CRLValues")
                    {
                        var crl = ReadValue(child, "EncapsulatedCRLValue");
                        var body = ReadSignedEnvelope(crl);
                        if (body.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
                            body.ReadIntegerBytes();
                        body.ReadSequence(); // Signature algorithm inside TBSCertList.
                        body.ReadSequence(); // Issuer name.
                        if (body.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UtcTime)))
                            body.ReadUtcTime();
                        else
                            body.ReadGeneralizedTime();
                        crls.Add(crl);
                    }
                    else
                    {
                        var response = ReadValue(child, "EncapsulatedOCSPValue");
                        ReadOcsp(response);
                        ocsp.Add(response);
                    }
                }
            }
        }

        private byte[] ReadValue(XmlElement element, string localName)
        {
            if (!Is(element, Xades, localName) || count == MaxEvidenceItems)
                throw new CryptographicException("Unexpected evidence XML or evidence item limit exceeded.");
            var bytes = ReadBase64(element);
            CountValue(bytes.Length);
            return bytes;
        }

        internal void CountValue(int length)
        {
            if (++count > MaxEvidenceItems || length is 0 or > MaxItemBytes ||
                (totalBytes += length) > MaxEvidenceBytes)
                throw new CryptographicException("Empty evidence value or evidence byte limit exceeded.");
        }
    }

    private static AsnReader ReadSignedEnvelope(ReadOnlyMemory<byte> bytes, bool allowCertificates = false)
    {
        var document = new AsnReader(bytes, AsnEncodingRules.DER);
        var signed = document.ReadSequence();
        var body = signed.ReadSequence();
        if (!body.HasData)
            throw new CryptographicException("Empty signed evidence body.");
        var algorithm = signed.ReadSequence();
        algorithm.ReadObjectIdentifier();
        if (algorithm.HasData)
            algorithm.ReadEncodedValue();
        algorithm.ThrowIfNotEmpty();
        signed.ReadBitString(out _);
        if (allowCertificates && signed.HasData)
        {
            var certificates = signed.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            certificates.ReadSequence();
            certificates.ThrowIfNotEmpty();
        }
        signed.ThrowIfNotEmpty();
        document.ThrowIfNotEmpty();
        return body;
    }

    private static void ReadOcsp(ReadOnlyMemory<byte> bytes)
    {
        var document = new AsnReader(bytes, AsnEncodingRules.DER);
        var response = document.ReadSequence();
        if (response.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            ReadBasicOcsp(bytes);
            return;
        }
        if (response.ReadEnumeratedValue<OcspStatus>() != OcspStatus.Successful)
            throw new CryptographicException("The OCSP wrapper does not contain a successful response.");
        var explicitResponse = response.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        var responseBytes = explicitResponse.ReadSequence();
        if (responseBytes.ReadObjectIdentifier() != BasicOcspResponseOid)
            throw new CryptographicException("Unsupported OCSP response encoding.");
        ReadBasicOcsp(responseBytes.ReadOctetString());
        responseBytes.ThrowIfNotEmpty();
        explicitResponse.ThrowIfNotEmpty();
        response.ThrowIfNotEmpty();
        document.ThrowIfNotEmpty();
    }

    private static void ReadBasicOcsp(ReadOnlyMemory<byte> bytes)
    {
        var body = ReadSignedEnvelope(bytes, allowCertificates: true);
        if (body.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            body.ReadEncodedValue(); // Optional ResponseData version.
        var responder = body.PeekTag();
        if (responder.TagClass != TagClass.ContextSpecific || responder.TagValue is not (1 or 2))
            throw new CryptographicException("Missing OCSP responder identifier.");
        body.ReadEncodedValue();
        body.ReadGeneralizedTime();
        if (!body.ReadSequence().HasData)
            throw new CryptographicException("Missing OCSP certificate responses.");
    }

    private enum OcspStatus { Successful }
}
