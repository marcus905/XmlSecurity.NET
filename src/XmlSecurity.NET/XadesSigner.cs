using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.DomXmlSignature;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

/// <summary>Exact detached payload bytes and their declared media type.</summary>
public sealed record XadesDetachedPayload(ReadOnlyMemory<byte> Content, string MediaType = "application/octet-stream");

/// <summary>Creates XAdES Baseline B signatures for the supported RSA profiles.</summary>
public static class XadesSigner
{
    private const string Xades = SameDocumentVerifier.Xades;

    /// <summary>
    /// Signs an unsigned XML document with the certificate's RSA private key and returns UTF-8 XML.
    /// The caller supplies the claimed signing time. The input stream remains open.
    /// </summary>
    public static byte[] SignEnveloped(Stream input, X509Certificate2 certificate, DateTimeOffset signingTime)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(certificate);

        var document = LoadDocument(input);
        var root = document.DocumentElement ?? throw new CryptographicException("A document element is required.");
        if (document.GetElementsByTagName("Signature", Ds).Count != 0)
            throw new CryptographicException("Expected an unsigned document.");

        return Sign(document, root, certificate, signingTime, null, null);
    }

    /// <summary>Signs one or more caller-supplied payloads in a standalone XAdES-B-B signature.</summary>
    public static byte[] SignDetached(IReadOnlyDictionary<string, XadesDetachedPayload> payloads,
        X509Certificate2 certificate, DateTimeOffset signingTime)
    {
        ArgumentNullException.ThrowIfNull(payloads);
        ArgumentNullException.ThrowIfNull(certificate);
        if (payloads.Count is < 1 or > 15)
            throw new CryptographicException("Expected 1 to 15 payloads plus the SignedProperties reference.");
        var supplied = BindDetachedContent(payloads.ToDictionary(entry => entry.Key, entry => entry.Value.Content,
            StringComparer.Ordinal));
        var mediaTypes = payloads.ToDictionary(entry => entry.Key, entry => entry.Value.MediaType,
            StringComparer.Ordinal);
        if (mediaTypes.Values.Any(string.IsNullOrWhiteSpace))
            throw new CryptographicException("A detached payload media type is required.");

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        return Sign(document, document, certificate, signingTime, supplied, mediaTypes);
    }

    private static byte[] Sign(XmlDocument document, XmlNode parent, X509Certificate2 certificate,
        DateTimeOffset signingTime, Dictionary<string, ReadOnlyMemory<byte>>? supplied,
        Dictionary<string, string>? mediaTypes)
    {
        using RSA? key = certificate.GetRSAPrivateKey();
        if (key is null || key.KeySize < 2048)
            throw new CryptographicException("An RSA private key of at least 2048 bits is required.");

        string suffix = Guid.NewGuid().ToString("N");
        string signatureId = "sig-" + suffix;
        string propertiesId = "props-" + suffix;


        var signature = Add(parent, "Signature");
        Declare(signature, "ds", Ds);
        signature.SetAttribute("Id", signatureId);

        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);
        List<(XmlElement Reference, string MediaType)> payloadReferences = [];
        if (supplied is null)
        {
            payloadReferences.Add((AddReference(signedInfo, "", enveloped: true), "text/xml"));
        }
        else
        {
            foreach (string uri in supplied.Keys)
                payloadReferences.Add((AddDetachedReference(signedInfo, uri), mediaTypes![uri]));
        }
        for (int i = 0; i < payloadReferences.Count; i++)
            payloadReferences[i].Reference.SetAttribute("Id", $"ref-{suffix}-{i}");
        var propertiesReference = AddReference(signedInfo, "#" + propertiesId, enveloped: false);
        propertiesReference.SetAttribute("Type", SameDocumentVerifier.SignedPropertiesType);

        var signatureValue = Add(signature, "SignatureValue");
        var x509Data = Add(Add(signature, "KeyInfo"), "X509Data");
        Add(x509Data, "X509Certificate").InnerText = Convert.ToBase64String(certificate.RawData);

        var qualifying = Add(Add(signature, "Object"), "QualifyingProperties", Xades);
        Declare(qualifying, "xades", Xades);
        qualifying.SetAttribute("Target", "#" + signatureId);
        var properties = Add(qualifying, "SignedProperties", Xades);
        properties.SetAttribute("Id", propertiesId);

        var signatureProperties = Add(properties, "SignedSignatureProperties", Xades);
        Add(signatureProperties, "SigningTime", Xades).InnerText =
            XmlConvert.ToString(signingTime.UtcDateTime, XmlDateTimeSerializationMode.Utc);
        var signingCertificate = Add(signatureProperties, "SigningCertificateV2", Xades);
        var cert = Add(signingCertificate, "Cert", Xades);
        var certDigest = Add(cert, "CertDigest", Xades);
        AddAlgorithm(certDigest, "DigestMethod", Sha256);
        Add(certDigest, "DigestValue").InnerText = Convert.ToBase64String(SHA256.HashData(certificate.RawData));

        var dataProperties = Add(properties, "SignedDataObjectProperties", Xades);
        foreach (var (reference, mediaType) in payloadReferences)
        {
            var dataFormat = Add(dataProperties, "DataObjectFormat", Xades);
            dataFormat.SetAttribute("ObjectReference", "#" + reference.GetAttribute("Id"));
            Add(dataFormat, "MimeType", Xades).InnerText = mediaType;
        }

        XmlDomLimits.Validate(document);
        WriteReferenceDigests(signature, signedInfo, supplied);
        WriteSignatureValue(key, signedInfo, canonicalization, signatureValue);
        XmlDomLimits.Validate(document);
        return Serialize(document);
    }

    private static XmlElement AddReference(XmlElement signedInfo, string uri, bool enveloped)
    {
        var reference = Add(signedInfo, "Reference");
        reference.SetAttribute("URI", uri);
        var transforms = Add(reference, "Transforms");
        if (enveloped)
            AddAlgorithm(transforms, "Transform", Enveloped);
        AddAlgorithm(transforms, "Transform", Exclusive);
        AddAlgorithm(reference, "DigestMethod", Sha256);
        Add(reference, "DigestValue");
        return reference;
    }
}
