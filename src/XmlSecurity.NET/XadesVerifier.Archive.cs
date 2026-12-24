using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using static XmlSecurity.NET.DomXmlSignature;

namespace XmlSecurity.NET;

public static partial class XadesVerifier
{
    /// <summary>Authenticates a supported XAdES signature and checks each archive timestamp in document order.</summary>
    /// <remarks>
    /// Supply the document signer's trusted certificate and the original URI-to-bytes bindings for detached signatures.
    /// The input is consumed from its current position and left open. Returns null when the signature fails verification,
    /// no archive is present, or the document or archive coverage is malformed or unsupported.
    /// Imprint and token-signature results are independent. TSA candidates are optional caller-owned certificates.
    /// Signature timestamp verification, certificate trust, revocation and qualification are separate decisions.
    /// </remarks>
    public static IReadOnlyList<XadesTimestampVerification>? VerifyArchiveTimestamps(Stream input,
        X509Certificate2 trustedCertificate, IReadOnlyDictionary<string, ReadOnlyMemory<byte>>? detachedContent = null,
        X509Certificate2Collection? signerCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedCertificate);
        CheckTimestampCandidateCount(signerCandidates);

        try
        {
            using var key = trustedCertificate.GetRSAPublicKey();
            if (key is null)
                return null;

            var supplied = detachedContent is null ? null : BindDetachedContent(detachedContent);
            var signature = SameDocumentVerifier.ReadSingleSignature(input);
            var references = XadesAugmenter.VerifySource(signature, key, trustedCertificate, supplied);
            var (signatureId, _, properties) = XadesEvidenceReader.ReadSignatureContext(signature);
            var evidence = XadesAugmenter.RequireLongTermEvidence(signatureId, properties, inspectUnverifiedArchiveTokens: true);
            if (evidence.ArchiveTimestamps.Count == 0)
                return null;

            return XadesAugmenter.EvaluateArchiveTimestamps(signature, references, properties, supplied, signerCandidates)
                .SelectMany(archive => archive.Results).ToList().AsReadOnly();
        }
        catch (Exception exception) when (IsVerificationFailure(exception) || exception is AsnContentException)
        {
            return null;
        }
    }
}
