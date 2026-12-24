using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;

namespace XmlSecurity.NET;

/// <summary>Result of comparing the token's imprint to the timestamp's covered bytes.</summary>
public enum XadesTimestampImprintStatus
{
    Unsupported,
    Match,
    Mismatch
}

/// <summary>Technical results for one token, independently of signature and certificate trust.</summary>
/// <param name="TimestampIndex">Zero-based index among containers of the requested timestamp type in document order.</param>
/// <param name="TimestampId">The timestamp container ID, if declared.</param>
/// <param name="TokenIndex">Zero-based token index inside that container.</param>
/// <param name="Token">The token and its claimed metadata.</param>
/// <param name="ImprintStatus">The result for the canonical SignatureValue or archive coverage.</param>
/// <param name="TokenSignerCertificate">DER of the verified token signer, or null if the token signature could not be verified.</param>
public sealed record XadesTimestampVerification(
    int TimestampIndex, string? TimestampId, int TokenIndex, XadesTimestampToken Token,
    XadesTimestampImprintStatus ImprintStatus, ReadOnlyMemory<byte>? TokenSignerCertificate)
{
    /// <summary>Whether the runtime verified the RFC 3161 token signature with an eligible signer certificate.</summary>
    public bool TokenSignatureValid => TokenSignerCertificate.HasValue;
}

public static partial class XadesVerifier
{
    /// <summary>Checks each signature timestamp's imprint and token signature independently.</summary>
    /// <remarks>
    /// Reads one XAdES signature and leaves the input open. Returns null for absent or malformed timestamp
    /// structures. Optional signer candidates are caller-owned certificates. These are technical timestamp
    /// checks. XMLDSIG integrity, chain trust, revocation and qualification are separate decisions.
    /// </remarks>
    public static IReadOnlyList<XadesTimestampVerification>? VerifySignatureTimestamps(Stream input,
        X509Certificate2Collection? signerCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        CheckTimestampCandidateCount(signerCandidates);

        try
        {
            var (_, signatureValue, properties) = XadesEvidenceReader.ReadSignatureContext(input);
            return VerifySignatureTimestamps(signatureValue, properties, signerCandidates);
        }
        catch (Exception exception) when (IsVerificationFailure(exception) || exception is AsnContentException)
        {
            return null;
        }
    }

    internal static void CheckTimestampCandidateCount(X509Certificate2Collection? signerCandidates)
    {
        if (signerCandidates?.Count > 64)
            throw new ArgumentException("Expected at most 64 candidate certificates.", nameof(signerCandidates));
    }

    internal static IReadOnlyList<XadesTimestampVerification>? VerifySignatureTimestamps(XmlElement signatureValue,
        XmlElement[] properties, X509Certificate2Collection? signerCandidates)
    {
        if (ReadBase64(signatureValue).Length == 0)
            return null;
        var values = new XadesEvidenceReader.BoundedEvidenceValues();
        var results = new List<XadesTimestampVerification>();
        int timestampIndex = 0;
        foreach (var property in properties.Where(property =>
            Is(property, SameDocumentVerifier.Xades, "SignatureTimeStamp")))
        {
            var (evidence, method, parsedTokens) = values.ReadTimestamp(property, inspectUnverifiedTokens: true);
            byte[]? canonical = TryCanonicalizeSignatureValue(signatureValue, method);
            for (int i = 0; i < evidence.Tokens.Count; i++)
            {
                var token = evidence.Tokens[i];
                var signer = VerifyTokenSignature(parsedTokens[i], signerCandidates);
                results.Add(new(timestampIndex, evidence.Id, i, token, VerifyImprint(token, canonical), signer));
            }
            timestampIndex++;
        }
        return results.Count == 0 ? null : results.AsReadOnly();
    }

    private static byte[]? TryCanonicalizeSignatureValue(XmlElement value, XmlElement? method)
    {
        if (method is null)
            return null;
        try
        {
            return CanonicalizeSignatureElement(value, method);
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }

    internal static XadesTimestampImprintStatus VerifyImprint(XadesTimestampToken token, byte[]? canonical)
    {
        if (canonical is null)
            return XadesTimestampImprintStatus.Unsupported;
        byte[]? actual = token.HashAlgorithmOid switch
        {
            "2.16.840.1.101.3.4.2.1" => SHA256.HashData(canonical),
            "2.16.840.1.101.3.4.2.2" => SHA384.HashData(canonical),
            "2.16.840.1.101.3.4.2.3" => SHA512.HashData(canonical),
            _ => null
        };
        if (actual is null)
            return XadesTimestampImprintStatus.Unsupported;
        return CryptographicOperations.FixedTimeEquals(actual, token.MessageImprint.Span)
            ? XadesTimestampImprintStatus.Match
            : XadesTimestampImprintStatus.Mismatch;
    }

    internal static ReadOnlyMemory<byte>? VerifyTokenSignature(Rfc3161TimestampToken? token, X509Certificate2Collection? candidates)
    {
        if (token is null)
            return null;
        try
        {
            // The runtime API also compares an imprint. Pass the token's own imprint so this result only
            // answers the RFC 3161 signer/certificate check. VerifyImprint performs the document comparison.
            var info = token.TokenInfo;
            if (!token.VerifySignatureForHash(info.GetMessageHash().Span, info.HashAlgorithmId, out var signer, candidates))
                return null;
            try
            {
                return signer.RawData;
            }
            finally
            {
                if (candidates is null || !candidates.Cast<X509Certificate2>().Any(candidate => ReferenceEquals(candidate, signer)))
                    signer.Dispose();
            }
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
