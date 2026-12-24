using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;
using static XmlSecurity.NET.SameDocumentVerifier;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

/// <summary>A caller-supplied RFC 3161 token, its canonicalization URI, and optional TSA validation material.</summary>
public sealed record XadesTimestampAugmentation(
    string CanonicalizationAlgorithm, ReadOnlyMemory<byte> EncodedToken, XadesValidationMaterial? ValidationData = null);

/// <summary>Adds caller-supplied long-term evidence to supported XAdES Baseline signatures.</summary>
public static partial class XadesAugmenter
{
    /// <summary>Returns the canonical SignatureValue bytes to send to a timestamp provider.</summary>
    /// <remarks>The input stays open. This operation does not verify the XML signature.</remarks>
    public static byte[] GetSignatureTimestampInput(Stream input, string canonicalizationAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(canonicalizationAlgorithm);
        var signature = ReadSingleSignature(input);
        var parts = Elements(signature);
        if (parts.Length < 2 || !Is(parts[0], Ds, "SignedInfo") || !Is(parts[1], Ds, "SignatureValue") ||
            parts.Skip(2).Any(part => Is(part, Ds, "SignatureValue")) || ReadBase64(parts[1]).Length == 0)
            throw new CryptographicException("Expected one non-empty SignatureValue.");

        var method = signature.OwnerDocument.CreateElement("CanonicalizationMethod", Ds);
        method.SetAttribute("Algorithm", canonicalizationAlgorithm);
        return CanonicalizeSignatureElement(parts[1], method);
    }

    /// <summary>Returns a UTF-8 XAdES signature with Baseline LT evidence and unchanged signed reference bytes.</summary>
    /// <remarks>
    /// The caller supplies the signature certificate, detached payloads if applicable, and validation material
    /// selected by the application. This method checks the XMLDSIG signature, timestamp bindings, and evidence
    /// encoding. Trust, revocation decisions, evidence completeness and qualification belong to the caller.
    /// The input stream and candidate certificates remain caller-owned.
    /// </remarks>
    public static byte[] AugmentBaselineB(Stream input, X509Certificate2 signingCertificate,
        IReadOnlyList<XadesTimestampAugmentation> timestamps, XadesValidationMaterial signatureValidationData,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? timestampSignerCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(timestamps);
        if (timestamps.Count == 0)
            throw new ArgumentException("Supply at least one signature timestamp.", nameof(timestamps));
        return Augment(input, signingCertificate, signatureValidationData, detachedContent,
            timestampSignerCandidates, timestamps, timestampValidationData: null);
    }

    /// <summary>Adds Baseline LT evidence while preserving the original Baseline T timestamps and signed bytes.</summary>
    /// <remarks>
    /// Supply per-timestamp material by zero-based SignatureTimeStamp container index, as reported by
    /// XadesVerifier.VerifySignatureTimestamps. The index covers all tokens in that container.
    /// The supported input has existing timestamps and no existing validation-value containers.
    /// The caller retains ownership of streams and certificates and determines evidence completeness and trust.
    /// </remarks>
    public static byte[] AugmentBaselineT(Stream input, X509Certificate2 signingCertificate,
        IReadOnlyDictionary<int, XadesValidationMaterial> timestampValidationData, XadesValidationMaterial signatureValidationData,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? timestampSignerCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(timestampValidationData);
        return Augment(input, signingCertificate, signatureValidationData, detachedContent,
            timestampSignerCandidates, newTimestamps: null, timestampValidationData);
    }

    private static byte[] Augment(Stream input, X509Certificate2 signingCertificate,
        XadesValidationMaterial signatureValidationData, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent,
        X509Certificate2Collection? timestampSignerCandidates, IReadOnlyList<XadesTimestampAugmentation>? newTimestamps,
        IReadOnlyDictionary<int, XadesValidationMaterial>? timestampValidationData)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(signingCertificate);
        ArgumentNullException.ThrowIfNull(signatureValidationData);
        XadesVerifier.CheckTimestampCandidateCount(timestampSignerCandidates);

        using RSA key = signingCertificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The supported XAdES profiles require an RSA signature certificate.");
        var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
        var signature = ReadSingleSignature(input);
        var before = VerifySource(signature, key, signingCertificate, supplied);
        byte[] signedInfo = CanonicalSignedInfo(signature);
        var values = new XadesEvidenceReader.BoundedEvidenceValues();
        XmlElement unsigned;
        IReadOnlyList<XadesTimestampVerification> originalTimestamps;
        if (newTimestamps is not null)
        {
            var signedProperties = before.Single(reference => reference.Element.GetAttribute("Type") == SignedPropertiesType).Target!;
            var qualifying = (XmlElement)signedProperties.ParentNode!;
            RequireChildren(qualifying, Xades, "SignedProperties");
            unsigned = Add(Add(qualifying, "UnsignedProperties", Xades), "UnsignedSignatureProperties", Xades);
            foreach (var item in newTimestamps)
            {
                ArgumentNullException.ThrowIfNull(item);
                var timestamp = Add(unsigned, "SignatureTimeStamp", Xades);
                timestamp.SetAttribute("Id", "ts-" + Guid.NewGuid().ToString("N"));
                AddAlgorithm(timestamp, "CanonicalizationMethod", item.CanonicalizationAlgorithm);
                WriteValue(timestamp, "EncapsulatedTimeStamp", item.EncodedToken, values);
                if (item.ValidationData is not null)
                    WriteTimestampMaterial(timestamp, item.ValidationData, values);
            }
            originalTimestamps = CheckTimestamps(Elements(signature)[1], Elements(unsigned), timestampSignerCandidates);
            if (originalTimestamps.Count != newTimestamps.Count)
                throw new CryptographicException("Unexpected number of signature timestamps.");
        }
        else
        {
            var (_, sourceValue, existing) = XadesEvidenceReader.ReadSignatureContext(signature);
            if (existing.Length == 0 || existing.Any(property => !Is(property, Xades, "SignatureTimeStamp")))
                throw new CryptographicException("Expected Baseline T timestamps before validation values are added.");
            originalTimestamps = CheckTimestamps(sourceValue, existing, timestampSignerCandidates);
            foreach (var timestamp in originalTimestamps)
                values.CountValue(timestamp.Token.EncodedToken.Length);

            unsigned = (XmlElement)existing[0].ParentNode!;
            foreach (var (index, material) in timestampValidationData!)
            {
                if ((uint)index >= (uint)existing.Length)
                    throw new ArgumentException("The timestamp index does not identify a SignatureTimeStamp container.",
                        nameof(timestampValidationData));
                ArgumentNullException.ThrowIfNull(material);
                WriteTimestampMaterial(existing[index], material, values);
            }
        }
        WriteMaterial(unsigned, signatureValidationData, values);

        byte[] xml = Serialize(signature.OwnerDocument);
        using var encoded = new MemoryStream(xml, writable: false);
        var completed = ReadSingleSignature(encoded);
        var after = VerifySource(completed, key, signingCertificate, supplied);
        CheckSignedBytes(before, signedInfo, completed, after);

        var (signatureId, signatureValue, properties) = XadesEvidenceReader.ReadSignatureContext(completed);
        var completedTimestamps = CheckTimestamps(signatureValue, properties, timestampSignerCandidates);
        CheckTimestampBytes(originalTimestamps, completedTimestamps);
        RequireLongTermEvidence(signatureId, properties);
        return xml;
    }

    private static void CheckSignedBytes(ReferenceResult[] before, byte[] signedInfo, XmlElement completed, ReferenceResult[] after)
    {
        if (!signedInfo.AsSpan().SequenceEqual(CanonicalSignedInfo(completed)) || before.Length != after.Length)
            throw new CryptographicException("Augmentation changed SignedInfo.");
        for (int i = 0; i < before.Length; i++)
        {
            if (before[i].Element.GetAttribute("URI") != after[i].Element.GetAttribute("URI") ||
                !before[i].Octets.AsSpan().SequenceEqual(after[i].Octets))
                throw new CryptographicException("Augmentation changed a signed reference.");
        }

    }

    private static void CheckTimestampBytes(IReadOnlyList<XadesTimestampVerification> originalTimestamps,
        IReadOnlyList<XadesTimestampVerification> completedTimestamps)
    {
        if (originalTimestamps.Count != completedTimestamps.Count)
            throw new CryptographicException("Augmentation changed the number of timestamp tokens.");
        for (int i = 0; i < originalTimestamps.Count; i++)
        {
            var original = originalTimestamps[i];
            var result = completedTimestamps[i];
            if (original.TimestampIndex != result.TimestampIndex || original.TimestampId != result.TimestampId ||
                original.TokenIndex != result.TokenIndex || !original.Token.EncodedToken.Span.SequenceEqual(result.Token.EncodedToken.Span))
                throw new CryptographicException("Augmentation changed a signature timestamp.");
        }
    }

    internal static XadesLongTermEvidence RequireLongTermEvidence(string signatureId, XmlElement[] properties,
        bool inspectUnverifiedArchiveTokens = false)
    {
        try
        {
            var evidence = XadesEvidenceReader.ReadEvidence(signatureId, properties, inspectUnverifiedArchiveTokens);
            if (evidence is null || (!HasRevocation(evidence.SignatureValidationData) &&
                !evidence.TimestampValidationData.Any(group => HasRevocation(group.Material))))
                throw new CryptographicException("The supported LT profile requires embedded revocation material.");
            return evidence;
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("Invalid encoded validation material.", exception);
        }
    }

    internal static ReferenceResult[] VerifySource(XmlElement element, RSA key, X509Certificate2 certificate,
        Dictionary<string, ReadOnlyMemory<byte>>? supplied)
    {
        var references = VerifyCore(element, key, supplied);
        if (VerifyXadesBindings(element, references, certificate, detached: supplied is not null) is null)
            throw new CryptographicException("Expected the supported XAdES signed properties and signature certificate.");
        return references;
    }

    private static IReadOnlyList<XadesTimestampVerification> CheckTimestamps(XmlElement value, XmlElement[] properties,
        X509Certificate2Collection? timestampSignerCandidates)
    {
        try
        {
            var checkedTimestamps = XadesVerifier.VerifySignatureTimestamps(value, properties, timestampSignerCandidates);
            if (checkedTimestamps is null ||
                checkedTimestamps.Any(result => result.ImprintStatus != XadesTimestampImprintStatus.Match ||
                    !result.TokenSignatureValid))
                throw new CryptographicException("A timestamp imprint or token signature could not be verified.");
            return checkedTimestamps;
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException("Invalid encoded timestamp.", exception);
        }
    }

    private static void WriteTimestampMaterial(XmlElement timestamp, XadesValidationMaterial material,
        XadesEvidenceReader.BoundedEvidenceValues values)
    {
        if (XadesEvidenceReader.IsEmpty(material))
            return;
        var group = timestamp.OwnerDocument.CreateElement("xades141", "TimeStampValidationData",
            XadesEvidenceReader.Xades141);
        timestamp.ParentNode!.InsertAfter(group, timestamp);
        WriteMaterial(group, material, values);
    }

    private static void WriteMaterial(XmlElement parent, XadesValidationMaterial material,
        XadesEvidenceReader.BoundedEvidenceValues values)
    {
        if (material.Certificates.Count != 0)
            WriteValues(Add(parent, "CertificateValues", Xades), "EncapsulatedX509Certificate", material.Certificates);
        if (HasRevocation(material))
        {
            var revocation = Add(parent, "RevocationValues", Xades);
            if (material.CertificateRevocationLists.Count != 0)
                WriteValues(Add(revocation, "CRLValues", Xades), "EncapsulatedCRLValue", material.CertificateRevocationLists);
            if (material.OcspResponses.Count != 0)
                WriteValues(Add(revocation, "OCSPValues", Xades), "EncapsulatedOCSPValue", material.OcspResponses);
        }
        void WriteValues(XmlElement parent, string name, IReadOnlyList<ReadOnlyMemory<byte>> entries)
        {
            foreach (var value in entries)
                WriteValue(parent, name, value, values);
        }
    }

    private static void WriteValue(XmlElement parent, string name, ReadOnlyMemory<byte> value,
        XadesEvidenceReader.BoundedEvidenceValues values)
    {
        values.CountValue(value.Length);
        Add(parent, name, Xades).InnerText = Convert.ToBase64String(value.Span);
    }

    private static byte[] CanonicalSignedInfo(XmlElement signature)
    {
        var signedInfo = Elements(signature)[0];
        return CanonicalizeSignatureElement(signedInfo, Elements(signedInfo)[0]);
    }

    private static bool HasRevocation(XadesValidationMaterial material) =>
        material.CertificateRevocationLists.Count != 0 || material.OcspResponses.Count != 0;
}
