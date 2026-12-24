using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static XmlSecurity.NET.DomXmlSignature;

namespace XmlSecurity.NET;

/// <summary>Verifies supported XAdES signatures, signature timestamps and archive timestamps.</summary>
public static partial class XadesVerifier
{
    /// <summary>Returns the authenticated payload bytes of a supported enveloped or enveloping XAdES signature.</summary>
    /// <remarks>
    /// Checks the XMLDSIG signature, both reference digests and the binding to the caller's trusted certificate.
    /// Returns null on verification failure. Reads from the stream's current position and leaves it open.
    /// </remarks>
    public static byte[]? VerifySameDocument(Stream input, X509Certificate2 trustedCertificate)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedCertificate);

        using RSA? key = trustedCertificate.GetRSAPublicKey();
        if (key is null)
            return null;

        try
        {
            var signature = SameDocumentVerifier.ReadSingleSignature(input);
            var results = VerifyCore(signature, key);
            if (results.Length != 2)
                return null;
            return SameDocumentVerifier.VerifyXadesBindings(signature, results, trustedCertificate, detached: false)?[0].Octets;
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }

    /// <summary>Returns each authenticated detached reference in SignedInfo order, or null on failure.</summary>
    /// <remarks>The caller supplies the trusted certificate and exact URI-to-bytes bindings. The stream stays open.</remarks>
    public static IReadOnlyList<VerifiedXmlReference>? VerifyDetached(Stream input, X509Certificate2 trustedCertificate,
        IReadOnlyDictionary<string, ReadOnlyMemory<byte>> detachedContent)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedCertificate);
        ArgumentNullException.ThrowIfNull(detachedContent);

        using RSA? key = trustedCertificate.GetRSAPublicKey();
        if (key is null)
            return null;

        try
        {
            var signature = SameDocumentVerifier.ReadSingleSignature(input);
            var results = VerifyCore(signature, key, BindDetachedContent(detachedContent));
            return SameDocumentVerifier.VerifyXadesBindings(signature, results, trustedCertificate, detached: true)
                ?.Select(payload => new VerifiedXmlReference(payload.Element.GetAttribute("URI"), payload.Octets))
                .ToArray();
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }
}
