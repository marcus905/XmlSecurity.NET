using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;

namespace XmlSecurity.NET;

/// <summary>Verifies the same-document XMLDSIG and XAdES profiles described in the README.</summary>
public static class SameDocumentVerifier
{
    internal const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    internal const string SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties";

    /// <summary>Returns the canonical octets of one authenticated reference, or null on verification failure.</summary>
    /// <remarks>Reads from the stream's current position and leaves the stream open.</remarks>
    public static byte[]? VerifyReference(Stream input, RSA trustedKey)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedKey);

        try
        {
            var references = VerifyCore(ReadSingleSignature(input), trustedKey);
            return references.Length == 1 ? references[0].Octets : null;
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }

    /// <summary>Returns the authenticated payload octets of a supported XAdES signature.</summary>
    /// <remarks>
    /// Checks the XMLDSIG signature, both reference digests and the binding to the caller's trusted
    /// certificate. Reads from the stream's current position and leaves the stream open.
    /// </remarks>
    /// <seealso cref="XadesVerifier.VerifySameDocument(Stream, X509Certificate2)"/>
    public static byte[]? VerifyXadesPayload(Stream input, X509Certificate2 trustedCertificate) =>
        XadesVerifier.VerifySameDocument(input, trustedCertificate);

    internal static XmlElement ReadSingleSignature(Stream input)
    {
        var document = LoadDocument(input);
        var signatures = document.GetElementsByTagName("Signature", Ds);
        if (signatures.Count != 1 || signatures[0] is not XmlElement signature)
            throw new CryptographicException("Expected exactly one Signature.");
        return signature;
    }

    internal static ReferenceResult[]? VerifyXadesBindings(XmlElement signature, ReferenceResult[] results,
        X509Certificate2 certificate, bool detached)
    {
        var propertyReferences = results.Where(result => result.Element.GetAttribute("Type") == SignedPropertiesType).ToArray();
        if (propertyReferences.Length != 1 || results.Length < 2)
            return null;
        var properties = propertyReferences[0];
        var payloads = results.Where(result => !ReferenceEquals(result, properties)).ToArray();
        var document = signature.OwnerDocument;
        var signatureParts = Elements(signature);
        if (signatureParts.Length < 3 || !Is(signatureParts[2], Ds, "KeyInfo"))
            return null;

        var x509Data = RequireChildren(signatureParts[2], Ds, "X509Data")[0];
        var certificates = Elements(x509Data);
        if (certificates.Length == 0 || certificates.Any(element => !Is(element, Ds, "X509Certificate")) ||
            !CryptographicOperations.FixedTimeEquals(ReadBase64(certificates[0]), certificate.RawData))
            return null;

        if (properties.Element.GetAttribute("Type") != SignedPropertiesType || !properties.Complete ||
            properties.Target is not { } signedProperties || !Is(signedProperties, Xades, "SignedProperties") ||
            signedProperties.ParentNode is not XmlElement qualifying || !Is(qualifying, Xades, "QualifyingProperties") ||
            qualifying.ParentNode is not XmlElement propertiesObject || !Is(propertiesObject, Ds, "Object") ||
            !ReferenceEquals(propertiesObject.ParentNode, signature) ||
            !ReferenceEquals(ResolveId(document, qualifying.GetAttribute("Target")), signature))
            return null;

        if (detached)
        {
            if (!ReferenceEquals(document.DocumentElement, signature) ||
                payloads.Any(payload => payload.Target is not null ||
                    payload.Element.GetAttribute("Type").Length != 0 ||
                    !IsDetachedUri(payload.Element.GetAttribute("URI"))))
                return null;
            foreach (var payload in payloads)
                RequireChildren(payload.Element, Ds, "DigestMethod", "DigestValue");
            if (payloads.Select(payload => payload.Element.GetAttribute("URI")).Distinct(StringComparer.Ordinal).Count() != payloads.Length)
                return null;
        }
        else
        {
            if (payloads.Length != 1)
                return null;
            var payload = payloads[0];
            bool enveloping = payload.Complete && payload.Element.GetAttribute("Type") == Ds + "Object" &&
                payload.Target is { } dataObject && Is(dataObject, Ds, "Object") &&
                ReferenceEquals(dataObject.ParentNode, signature) && !ReferenceEquals(dataObject, propertiesObject);
            bool enveloped = payload.WholeDocumentWithoutSignature && payload.Element.GetAttribute("Type").Length == 0 &&
                !ReferenceEquals(document.DocumentElement, signature);
            if (!enveloping && !enveloped)
                return null;
        }
        var propertiesParts = RequireChildren(signedProperties, Xades,
            "SignedSignatureProperties", "SignedDataObjectProperties");
        var signatureProperties = RequireChildren(propertiesParts[0], Xades, "SigningTime", "SigningCertificateV2");
        var signingCert = RequireChildren(signatureProperties[1], Xades, "Cert")[0];
        var certParts = Elements(signingCert);
        if (certParts.Length is < 1 or > 2 || !Is(certParts[0], Xades, "CertDigest") ||
            certParts.Length == 2 && !Is(certParts[1], Xades, "IssuerSerialV2"))
            return null;
        var digestParts = RequireChildren(certParts[0], Ds, "DigestMethod", "DigestValue");
        RequireChildren(digestParts[0], Ds);

        var dataFormats = Elements(propertiesParts[1]);
        var payloadReferences = new HashSet<XmlElement>(payloads.Select(payload => payload.Element),
            ReferenceEqualityComparer.Instance);
        foreach (var dataFormat in dataFormats)
        {
            if (!Is(dataFormat, Xades, "DataObjectFormat") ||
                detached && Elements(dataFormat).Count(element =>
                    Is(element, Xades, "MimeType") && !string.IsNullOrWhiteSpace(element.InnerText)) != 1 ||
                !payloadReferences.Remove(ResolveId(document, dataFormat.GetAttribute("ObjectReference"))))
                return null;
        }
        if (payloadReferences.Count != 0)
            return null;
        byte[] expected = ReadBase64(digestParts[1]);
        byte[] actual = digestParts[0].GetAttribute("Algorithm") switch
        {
            Sha256 => SHA256.HashData(certificate.RawData),
            XmlSignatureAlgorithms.Sha384 => SHA384.HashData(certificate.RawData),
            Sha512 => SHA512.HashData(certificate.RawData),
            _ => throw new CryptographicException("Unsupported signing certificate digest.")
        };
        return CryptographicOperations.FixedTimeEquals(actual, expected) ? payloads : null;
    }
}
