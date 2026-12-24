using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    /// <summary>Signs detached streams with RSA-SHA256 and SHA-256 reference digests, without buffering payloads.</summary>
    /// <remarks>Each stream is read from its current position to EOF once and left open.</remarks>
    public static byte[] SignDetachedStreams(RSA signingKey, IReadOnlyDictionary<string, Stream> content) =>
        SignDetachedStreams(signingKey, content, []);

    /// <summary>Signs detached streams, applying the Base64 transform to the selected exact URIs.</summary>
    /// <remarks>Each stream is read from its current position to EOF once and left open.</remarks>
    public static byte[] SignDetachedStreams(RSA signingKey, IReadOnlyDictionary<string, Stream> content,
        IReadOnlyCollection<string> base64References)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentNullException.ThrowIfNull(base64References);
        GetSignatureAlgorithm(RsaSha256).ValidateKey(signingKey);
        var supplied = BindStreams(content);
        if (supplied.Count == 0)
            throw new CryptographicException("At least one detached reference is required.");

        var encoded = new HashSet<string>(StringComparer.Ordinal);
        foreach (string uri in base64References)
            if (uri is null || !supplied.ContainsKey(uri) || !encoded.Add(uri))
                throw new CryptographicException("Expected distinct Base64 reference URIs from the supplied streams.");

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var signature = Add(document, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);

        var pending = new List<(XmlElement DigestValue, Stream Stream, bool DecodeBase64)>(supplied.Count);
        foreach (var (uri, stream) in supplied)
        {
            bool decodeBase64 = encoded.Contains(uri);
            var reference = AddDetachedReference(signedInfo, uri, decodeBase64);
            pending.Add(((XmlElement)reference.LastChild!, stream, decodeBase64));
        }
        XmlDomLimits.Validate(document);
        foreach (var item in pending)
            item.DigestValue.InnerText = Convert.ToBase64String(HashDetachedStream(item.Stream, item.DecodeBase64));

        WriteSignatureValue(signingKey, signedInfo, canonicalization, Add(signature, "SignatureValue"));
        return Serialize(document);
    }

    /// <summary>Verifies raw or Base64-transformed detached SHA-256 references without buffering payloads.</summary>
    /// <remarks>
    /// SignatureValue is checked before any stream is read. Each referenced stream is read from its
    /// current position to EOF once and left open. There is no file or network resolution.
    /// </remarks>
    public static bool VerifyDetachedStreams(XmlElement signature, RSA trustedKey, IReadOnlyDictionary<string, Stream> content)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(trustedKey);
        try
        {
            var supplied = BindStreams(content);
            var references = AuthenticateSignedInfo(signature, trustedKey);
            var pending = new List<(Stream Stream, byte[] Digest, bool DecodeBase64)>(references.Length);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var reference in references)
            {
                string uri = reference.GetAttribute("URI");
                if (!seen.Add(uri) || !supplied.TryGetValue(uri, out var stream) ||
                    reference.GetAttribute("Type") == Ds + "Manifest")
                    return false;
                var parts = RequireChildren(reference, Ds, Elements(reference).Length == 3
                    ? ["Transforms", "DigestMethod", "DigestValue"]
                    : ["DigestMethod", "DigestValue"]);
                bool decodeBase64 = parts.Length == 3;
                if (decodeBase64)
                    RequireAlgorithm(RequireChildren(parts[0], Ds, "Transform")[0], Base64Transform);
                RequireAlgorithm(parts[^2], Sha256);
                byte[] expected = ReadBase64(parts[^1]);
                if (expected.Length != SHA256.HashSizeInBytes)
                    return false;
                pending.Add((stream, expected, decodeBase64));
            }

            return pending.All(item => CryptographicOperations.FixedTimeEquals(
                HashDetachedStream(item.Stream, item.DecodeBase64), item.Digest));
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return false;
        }
    }

    private static byte[] HashDetachedStream(Stream stream, bool decodeBase64)
    {
        if (!decodeBase64)
            return SHA256.HashData(stream);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        const int readSize = 8192;
        Span<byte> buffer = stackalloc byte[readSize + 3];
        int carry = 0;
        bool padded = false;
        int read;
        while ((read = stream.Read(buffer.Slice(carry, readSize))) != 0)
        {
            var chunk = buffer.Slice(carry, read);
            int length = carry + CompactBase64(chunk, chunk);
            if (padded && length != 0)
                throw new CryptographicException("Unexpected Base64 data after padding.");

            int complete = length / 4 * 4;
            if (Base64.DecodeFromUtf8InPlace(buffer[..complete], out int decoded) != OperationStatus.Done)
                throw new CryptographicException("Invalid Base64 transform input.");

            hash.AppendData(buffer[..decoded]);
            padded |= decoded < complete / 4 * 3;
            carry = length - complete;
            buffer.Slice(complete, carry).CopyTo(buffer);
        }
        if (carry != 0)
            throw new CryptographicException("Incomplete Base64 transform input.");
        return hash.GetHashAndReset();
    }

    private static Dictionary<string, Stream> BindStreams(IReadOnlyDictionary<string, Stream> content)
    {
        ArgumentNullException.ThrowIfNull(content);
        var supplied = new Dictionary<string, Stream>(StringComparer.Ordinal);
        var streams = new HashSet<Stream>(ReferenceEqualityComparer.Instance);
        foreach (var (uri, stream) in content)
        {
            if (supplied.Count == MaxReferences || !IsDetachedUri(uri) || stream is null || !stream.CanRead ||
                !streams.Add(stream) || !supplied.TryAdd(uri, stream))
                throw new CryptographicException("Expected up to 16 distinct detached URIs and readable streams.");
        }
        return supplied;
    }
}
