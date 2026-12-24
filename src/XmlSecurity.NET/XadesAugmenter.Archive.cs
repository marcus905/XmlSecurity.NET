using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;
using static XmlSecurity.NET.SameDocumentVerifier;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class XadesAugmenter
{
    /// <summary>Returns the bounded input for the next archive timestamp on a supported Baseline LT or LTA signature.</summary>
    /// <remarks>The input stays open. Use the same canonicalization URI and original detached content during augmentation.</remarks>
    public static byte[] GetArchiveTimestampInput(Stream input, X509Certificate2 signingCertificate,
        string canonicalizationAlgorithm, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? timestampSignerCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(canonicalizationAlgorithm);
        using var key = GetArchiveSigningKey(input, signingCertificate, timestampSignerCandidates);
        var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
        var source = ReadArchiveSource(input, signingCertificate, key, supplied, timestampSignerCandidates);
        var method = source.Signature.OwnerDocument.CreateElement("CanonicalizationMethod", Ds);
        method.SetAttribute("Algorithm", canonicalizationAlgorithm);
        return BuildArchiveInput(source.Signature, source.References, source.Properties, method, supplied);
    }

    /// <summary>Adds the first archive timestamp to a supported XAdES Baseline LT signature.</summary>
    /// <remarks>
    /// The caller supplies the timestamp token and any archive TSA evidence. The method verifies the token's
    /// imprint and signature and compares the existing signed and archive-covered bytes after serialization.
    /// The caller owns evidence selection, trust, and revocation policy. The input stays open.
    /// </remarks>
    public static byte[] AugmentBaselineLT(Stream input, X509Certificate2 signingCertificate,
        XadesTimestampAugmentation archiveTimestamp, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? timestampSignerCandidates = null) =>
        AppendArchiveTimestamp(input, signingCertificate, archiveTimestamp, detachedContent, timestampSignerCandidates, renewal: false);

    /// <summary>Appends a caller-supplied archive timestamp to an existing Baseline LTA signature.</summary>
    /// <remarks>
    /// Use GetArchiveTimestampInput to prepare the request. The method verifies the prior archive coverage and
    /// the new token and preserves preceding evidence and signed reference bytes. The caller owns trust policy.
    /// </remarks>
    public static byte[] RenewArchiveTimestamp(Stream input, X509Certificate2 signingCertificate,
        XadesTimestampAugmentation archiveTimestamp, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? timestampSignerCandidates = null) =>
        AppendArchiveTimestamp(input, signingCertificate, archiveTimestamp, detachedContent, timestampSignerCandidates, renewal: true);

    private static byte[] AppendArchiveTimestamp(Stream input, X509Certificate2 signingCertificate,
        XadesTimestampAugmentation archiveTimestamp, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent,
        X509Certificate2Collection? timestampSignerCandidates, bool renewal)
    {
        ArgumentNullException.ThrowIfNull(archiveTimestamp);
        using var key = GetArchiveSigningKey(input, signingCertificate, timestampSignerCandidates);
        var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
        var source = ReadArchiveSource(input, signingCertificate, key, supplied, timestampSignerCandidates);
        if (renewal != (source.Archives.Count != 0))
            throw new CryptographicException(renewal
                ? "Expected an existing archive timestamp for renewal."
                : "Expected Baseline LT before the first archive timestamp.");
        byte[] signedInfo = CanonicalSignedInfo(source.Signature);
        var unsigned = source.Properties[0].ParentNode!;
        var archive = source.Signature.OwnerDocument.CreateElement("xades141", "ArchiveTimeStamp", XadesEvidenceReader.Xades141);
        archive.SetAttribute("Id", "ats-" + Guid.NewGuid().ToString("N"));
        var method = AddAlgorithm(archive, "CanonicalizationMethod", archiveTimestamp.CanonicalizationAlgorithm);
        byte[] before = BuildArchiveInput(source.Signature, source.References, source.Properties, method, supplied);

        unsigned.AppendChild(archive);
        var values = new XadesEvidenceReader.BoundedEvidenceValues();
        WriteValue(archive, "EncapsulatedTimeStamp", archiveTimestamp.EncodedToken, values);
        var parsed = values.ReadTimestamp(archive);
        var token = parsed.Evidence.Tokens.Single();
        if (XadesVerifier.VerifyImprint(token, before) != XadesTimestampImprintStatus.Match ||
            XadesVerifier.VerifyTokenSignature(parsed.ParsedTokens.Single(), timestampSignerCandidates) is null)
            throw new CryptographicException("The archive timestamp imprint or token signature could not be verified.");
        if (archiveTimestamp.ValidationData is { } validation)
            WriteTimestampMaterial(archive, validation, values);

        byte[] xml = Serialize(source.Signature.OwnerDocument);
        using var encoded = new MemoryStream(xml, writable: false);
        var completed = ReadSingleSignature(encoded);
        var references = VerifySource(completed, key, signingCertificate, supplied);
        CheckSignedBytes(source.References, signedInfo, completed, references);
        var (signatureId, signatureValue, properties) = XadesEvidenceReader.ReadSignatureContext(completed);
        CheckTimestampBytes(source.Timestamps, CheckTimestamps(signatureValue, properties, timestampSignerCandidates));
        var evidence = RequireLongTermEvidence(signatureId, properties);
        int archiveIndex = source.Properties.Length;
        if (evidence.ArchiveTimestamps.Count != source.Archives.Count + 1 || properties.Length <= archiveIndex ||
            !Is(properties[archiveIndex], XadesEvidenceReader.Xades141, "ArchiveTimeStamp") ||
            archive.GetAttribute("Id") != evidence.ArchiveTimestamps[^1].Id ||
            evidence.ArchiveTimestamps[^1].Tokens.Count != 1 ||
            !token.EncodedToken.Span.SequenceEqual(evidence.ArchiveTimestamps[^1].Tokens[0].EncodedToken.Span))
            throw new CryptographicException("Augmentation changed the archive timestamp.");
        var previous = VerifyArchiveTimestamps(completed, references, properties[..archiveIndex], supplied, timestampSignerCandidates);
        if (source.Archives.Count != previous.Count)
            throw new CryptographicException("Augmentation changed the number of earlier archive timestamps.");
        for (int i = 0; i < previous.Count; i++)
        {
            var original = source.Archives[i];
            var output = previous[i];
            if (original.Timestamp.Id != output.Timestamp.Id ||
                original.Timestamp.CanonicalizationAlgorithm != output.Timestamp.CanonicalizationAlgorithm ||
                !original.CoverageDigest.AsSpan().SequenceEqual(output.CoverageDigest) ||
                original.Timestamp.Tokens.Count != output.Timestamp.Tokens.Count ||
                original.Timestamp.Tokens.Where((value, index) =>
                    !value.EncodedToken.Span.SequenceEqual(output.Timestamp.Tokens[index].EncodedToken.Span)).Any())
                throw new CryptographicException("Augmentation changed an earlier archive timestamp or its covered bytes.");
        }
        byte[] after = BuildArchiveInput(completed, references, properties[..archiveIndex],
            Elements(properties[archiveIndex])[0], supplied);
        if (!before.AsSpan().SequenceEqual(after))
            throw new CryptographicException("Augmentation changed bytes covered by the archive timestamp.");
        return xml;
    }

    private static RSA GetArchiveSigningKey(Stream input, X509Certificate2 certificate, X509Certificate2Collection? candidates)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(certificate);
        XadesVerifier.CheckTimestampCandidateCount(candidates);
        return certificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The supported XAdES profiles require an RSA signature certificate.");
    }

    private static (XmlElement Signature, ReferenceResult[] References, XmlElement[] Properties,
        IReadOnlyList<XadesTimestampVerification> Timestamps, IReadOnlyList<VerifiedArchive> Archives) ReadArchiveSource(Stream input,
        X509Certificate2 certificate, RSA key, Dictionary<string, ReadOnlyMemory<byte>>? supplied,
        X509Certificate2Collection? candidates)
    {
        var signature = ReadSingleSignature(input);
        var references = VerifySource(signature, key, certificate, supplied);
        var (signatureId, value, properties) = XadesEvidenceReader.ReadSignatureContext(signature);
        RequireLongTermEvidence(signatureId, properties);
        return (signature, references, properties, CheckTimestamps(value, properties, candidates),
            VerifyArchiveTimestamps(signature, references, properties, supplied, candidates));
    }

    private sealed record VerifiedArchive(XadesSignatureTimestamp Timestamp, byte[] CoverageDigest);

    private static IReadOnlyList<VerifiedArchive> VerifyArchiveTimestamps(XmlElement signature,
        ReferenceResult[] references, XmlElement[] properties, Dictionary<string, ReadOnlyMemory<byte>>? supplied,
        X509Certificate2Collection? candidates)
    {
        var archives = new List<VerifiedArchive>();
        foreach (var (timestamp, covered, results) in EvaluateArchiveTimestamps(signature, references, properties, supplied, candidates))
        {
            if (results.Any(result => result.ImprintStatus != XadesTimestampImprintStatus.Match || !result.TokenSignatureValid))
                throw new CryptographicException("An earlier archive timestamp imprint or token signature could not be verified.");
            archives.Add(new(timestamp, SHA256.HashData(covered)));
        }
        return archives;
    }

    internal static IEnumerable<(XadesSignatureTimestamp Timestamp, byte[] Covered, XadesTimestampVerification[] Results)>
        EvaluateArchiveTimestamps(XmlElement signature, ReferenceResult[] references, XmlElement[] properties,
            Dictionary<string, ReadOnlyMemory<byte>>? supplied, X509Certificate2Collection? candidates)
    {
        var values = new XadesEvidenceReader.BoundedEvidenceValues();
        int timestampIndex = 0;
        for (int i = 0; i < properties.Length; i++)
        {
            if (!Is(properties[i], XadesEvidenceReader.Xades141, "ArchiveTimeStamp"))
                continue;
            var (timestamp, method, tokens) = values.ReadTimestamp(properties[i], inspectUnverifiedTokens: true);
            if (method is null)
                throw new CryptographicException("The archive timestamp must declare its canonicalization method.");
            // Only the properties before this archive timestamp contributed to its imprint. Its own
            // validation data and later timestamps contribute only to subsequent archive imprints.
            byte[] covered = BuildArchiveInput(signature, references, properties[..i], method, supplied);
            var results = new XadesTimestampVerification[tokens.Count];
            for (int j = 0; j < tokens.Count; j++)
            {
                var token = timestamp.Tokens[j];
                results[j] = new(timestampIndex, timestamp.Id, j, token, XadesVerifier.VerifyImprint(token, covered),
                    XadesVerifier.VerifyTokenSignature(tokens[j], candidates));
            }
            yield return (timestamp, covered, results);
            timestampIndex++;
        }
    }

    private static byte[] BuildArchiveInput(XmlElement signature, ReferenceResult[] references, XmlElement[] properties,
        XmlElement method, Dictionary<string, ReadOnlyMemory<byte>>? supplied)
    {
        using var bytes = new MemoryStream();
        foreach (var reference in references)
            Append(reference.ImplicitCanonicalization
                ? ProcessReference(signature, reference.Element, supplied, method).Octets
                : reference.Octets);

        var parts = Elements(signature);
        foreach (var part in parts.Take(3))
            Append(CanonicalizeSignatureElement(part, method));
        foreach (var property in properties)
            Append(CanonicalizeSignatureElement(property, method));
        foreach (var part in parts.Skip(3))
            if (!part.ChildNodes.OfType<XmlElement>().Any(child => Is(child, Xades, "QualifyingProperties")))
                Append(CanonicalizeSignatureElement(part, method));
        return bytes.ToArray();

        void Append(byte[] octets)
        {
            CheckReferenceOutputSize(bytes.Length + octets.Length);
            bytes.Write(octets);
        }
    }
}
