using System.Security.Cryptography;
using System.Text;
using System.Xml;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    private const int MaxStreamEpilogBytes = 64_000;
    private const int MaxStreamInstructionCharacters = 64_000;

    /// <summary>Streams an unsigned document to UTF-8 output and appends its whole-document enveloped signature.</summary>
    /// <remarks>Both streams stay open. Discard signing output if the call fails.</remarks>
    public static void SignEnvelopedStream(Stream input, Stream output, RSA signingKey)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(signingKey);
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Use separate input and output streams.", nameof(output));
        GetSignatureAlgorithm(RsaSha256).ValidateKey(signingKey);

        using var writer = CreateStreamingWriter(output, MaxStreamDocumentSize);
        using var epilog = new MemoryStream();
        using var hash = SHA256.Create();
        using var hashing = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write);
        using (var tail = CreateStreamingWriter(epilog, MaxStreamEpilogBytes, ConformanceLevel.Fragment))
            ScanEnvelopedStream(input, hashing, writer, tail);
        hashing.FlushFinalBlock();
        CreateEnvelopedStreamSignature(signingKey, hash.Hash!).WriteTo(writer);
        writer.WriteFullEndElement();
        writer.WriteRaw(Encoding.UTF8.GetString(epilog.GetBuffer(), 0, (int)epilog.Length));
    }

    /// <summary>Verifies one whole-document enveloped signature using the supplied key.</summary>
    /// <remarks>
    /// The input stays open. If a separate canonical output stream is supplied, canonical bytes are buffered
    /// within the reference limit and written only after successful verification. That stream also stays open.
    /// </remarks>
    public static bool VerifyEnvelopedStream(Stream input, RSA trustedKey, Stream? canonicalOutput = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedKey);
        if (ReferenceEquals(input, canonicalOutput))
            throw new ArgumentException("Use a separate stream for canonical output.", nameof(canonicalOutput));

        using var canonical = canonicalOutput is null ? null : new MemoryStream();
        try
        {
            using var hash = SHA256.Create();
            using var hashing = new CryptoStream(canonical ?? Stream.Null, hash, CryptoStreamMode.Write, leaveOpen: true);
            var signature = ScanEnvelopedStream(input, hashing);
            if (signature is null)
                return false;
            hashing.FlushFinalBlock();

            var signatureParts = RequireChildren(signature, Ds, "SignedInfo", "SignatureValue");
            var signedInfo = RequireChildren(signatureParts[0], Ds, "CanonicalizationMethod", "SignatureMethod", "Reference");
            RequireAlgorithm(signedInfo[0], Exclusive);
            RequireAlgorithm(signedInfo[1], RsaSha256);
            var reference = signedInfo[2];
            if (!reference.HasAttribute("URI") || reference.GetAttribute("URI").Length != 0 ||
                reference.GetAttribute("Type").Length != 0)
                return false;
            var parts = RequireChildren(reference, Ds, "Transforms", "DigestMethod", "DigestValue");
            var transforms = RequireChildren(parts[0], Ds, "Transform", "Transform");
            RequireAlgorithm(transforms[0], Enveloped);
            RequireAlgorithm(transforms[1], Exclusive);
            RequireAlgorithm(parts[1], Sha256);
            AuthenticateSignedInfo(signature, trustedKey);
            if (!CryptographicOperations.FixedTimeEquals(hash.Hash!, ReadBase64(parts[2])))
                return false;
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return false;
        }

        if (canonical is not null)
        {
            canonical.Position = 0;
            canonical.CopyTo(canonicalOutput!);
        }
        return true;
    }

    private static XmlElement? ScanEnvelopedStream(Stream input, Stream digestOutput, XmlWriter? output = null,
        XmlWriter? epilog = null)
    {
        using var reader = CreateStreamingReader(input);
        using var writer = XmlDictionaryWriter.CreateTextWriter(Stream.Null, Encoding.UTF8, ownsStream: false);
        using var canonical = new LimitedXmlOutput(digestOutput, MaxReferenceBytes);
        writer.StartCanonicalization(canonical, includeComments: false, inclusivePrefixes: null);
        var text = new char[4096];
        XmlElement? signature = null;
        bool rootStarted = false;
        bool rootEnded = false;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                if (InspectStreamElement(reader).Signature)
                {
                    if (output is not null || signature is not null || reader.Depth != 1)
                        throw new CryptographicException("Expected one Signature directly inside the document element.");
                    signature = CaptureStreamingElement(reader, text, MaxStreamSignatureBytes, RejectNestedSignature, out _);
                    continue;
                }
                if (reader.Depth == 0)
                {
                    rootStarted = true;
                    rootEnded = reader.IsEmptyElement;
                }
            }

            if (reader.NodeType == XmlNodeType.ProcessingInstruction)
            {
                WriteCanonicalInstruction(reader, writer, canonical, rootStarted, rootEnded);
                (rootEnded ? epilog : output)?.WriteProcessingInstruction(reader.Name, reader.Value);
                continue;
            }
            if (reader.NodeType == XmlNodeType.Comment)
            {
                (rootEnded ? epilog : output)?.WriteComment(reader.Value);
                continue;
            }
            if (reader.Depth == 0)
            {
                if (reader.NodeType == XmlNodeType.EndElement)
                {
                    writer.WriteFullEndElement();
                    rootEnded = true;
                    continue;
                }
                if (reader.NodeType != XmlNodeType.Element)
                    continue;
            }

            CopyStreamNode(reader, writer, text, output, keepMirrorElementOpen: reader.Depth == 0);
        }
        writer.EndCanonicalization();
        return signature;
    }

    private static void RejectNestedSignature(XmlReader reader)
    {
        if (InspectStreamElement(reader).Signature)
            throw new CryptographicException("Nested Signature elements are outside the streaming profile.");
    }

    private static void WriteCanonicalInstruction(XmlReader reader, XmlDictionaryWriter writer, Stream canonical,
        bool rootStarted, bool rootEnded)
    {
        if (reader.Name.Length + reader.Value.Length > MaxStreamInstructionCharacters)
            throw new CryptographicException("The processing instruction exceeds the streaming limit.");

        // The dictionary writer does not support processing instructions. An omitted comment closes a
        // pending start tag before the canonical instruction is written to the same output stream.
        if (rootStarted && !rootEnded)
            writer.WriteComment(string.Empty);
        writer.Flush();
        if (rootEnded)
            canonical.WriteByte((byte)'\n');
        string instruction = reader.Value.Length == 0
            ? $"<?{reader.Name}?>"
            : $"<?{reader.Name} {reader.Value}?>";
        canonical.Write(Encoding.UTF8.GetBytes(instruction));
        if (!rootStarted)
            canonical.WriteByte((byte)'\n');
    }

    private static XmlElement CreateEnvelopedStreamSignature(RSA key, byte[] digest)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var signature = Add(document, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);
        var reference = Add(signedInfo, "Reference");
        reference.SetAttribute("URI", string.Empty);
        var transforms = Add(reference, "Transforms");
        AddAlgorithm(transforms, "Transform", Enveloped);
        AddAlgorithm(transforms, "Transform", Exclusive);
        AddAlgorithm(reference, "DigestMethod", Sha256);
        Add(reference, "DigestValue").InnerText = Convert.ToBase64String(digest);
        WriteSignatureValue(key, signedInfo, canonicalization, Add(signature, "SignatureValue"));
        return signature;
    }
}
