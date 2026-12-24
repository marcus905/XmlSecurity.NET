using System.Security.Cryptography;
using System.Text;
using System.Xml;
using XmlSecurity.NET.Transforms;
using static XmlSecurity.NET.XmlSignatureWriter;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    private const int MaxStreamDocumentSize = 32_000_000;
    private const int MaxStreamSignatureBytes = 64_000;
    private const int MaxStreamPayloadBytes = 4_000_000;
    private const int MaxStreamDepth = 64;
    private const int MaxStreamAttributes = 128;

    /// <summary>Appends a Signature covering one ID-bearing direct child of the document element.</summary>
    /// <remarks>
    /// The input is consumed forward-only and the signed XML is written as UTF-8. Both streams stay open.
    /// Discard output if signing fails. Only the referenced child is authenticated.
    /// </remarks>
    public static void SignSameDocumentStream(Stream input, Stream output, RSA signingKey, string targetId) =>
        SignSameDocumentReferencesStream(input, output, signingKey, [targetId]);

    /// <summary>Appends a Signature covering the given direct children in the order of targetIds.</summary>
    /// <remarks>Each ID must resolve to a distinct direct child. Both streams stay open. Discard output on failure.</remarks>
    public static void SignSameDocumentReferencesStream(Stream input, Stream output, RSA signingKey,
        IReadOnlyList<string> targetIds)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(signingKey);
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Use separate input and output streams.", nameof(output));
        string[] orderedIds = BindStreamTargetIds(targetIds);
        GetSignatureAlgorithm(RsaSha256).ValidateKey(signingKey);

        using var writer = CreateStreamingWriter(output, MaxStreamDocumentSize);
        ScanSameDocumentStream(input, orderedIds, writer, signingKey);
    }

    /// <summary>Verifies the expected direct child and returns its authenticated canonical bytes, or null.</summary>
    /// <remarks>The input is consumed forward-only and left open. The rest of the document is unsigned.</remarks>
    public static VerifiedXmlReference? VerifySameDocumentStream(Stream input, RSA trustedKey, string targetId) =>
        VerifySameDocumentReferencesStream(input, trustedKey, [targetId])?[0];

    /// <summary>Returns verified canonical bytes in SignedInfo order for the exact expected set of direct children.</summary>
    /// <remarks>The input stays open. Returns null on verification failure. The rest of the document is unsigned.</remarks>
    public static IReadOnlyList<VerifiedXmlReference>? VerifySameDocumentReferencesStream(Stream input, RSA trustedKey,
        IReadOnlyList<string> targetIds)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(trustedKey);
        try
        {
            string[] orderedIds = BindStreamTargetIds(targetIds);
            var (payloads, signature) = ScanSameDocumentStream(input, orderedIds, output: null, signingKey: null);
            var signatureParts = RequireChildren(signature!, Ds, "SignedInfo", "SignatureValue");
            var signedInfo = Elements(signatureParts[0]);
            if (signedInfo.Length != orderedIds.Length + 2 ||
                !Is(signedInfo[0], Ds, "CanonicalizationMethod") || !Is(signedInfo[1], Ds, "SignatureMethod"))
                return null;
            RequireAlgorithm(signedInfo[0], Exclusive);
            RequireAlgorithm(signedInfo[1], RsaSha256);
            var references = AuthenticateSignedInfo(signature!, trustedKey);
            var pending = new List<(string Uri, XmlElement Payload, byte[] Digest)>(references.Length);
            foreach (var reference in references)
            {
                string uri = reference.GetAttribute("URI");
                if (!uri.StartsWith('#') || !payloads.Remove(uri[1..], out var payload) ||
                    reference.GetAttribute("Type").Length != 0)
                    return null;
                var parts = RequireChildren(reference, Ds, "Transforms", "DigestMethod", "DigestValue");
                RequireAlgorithm(RequireChildren(parts[0], Ds, "Transform")[0], Exclusive);
                RequireAlgorithm(parts[1], Sha256);
                byte[] digest = ReadBase64(parts[2]);
                if (digest.Length != SHA256.HashSizeInBytes)
                    return null;
                pending.Add((uri, payload, digest));
            }

            var results = new List<VerifiedXmlReference>(pending.Count);
            long totalBytes = 0;
            foreach (var item in pending)
            {
                byte[] canonical = CanonicalizeStreamPayload(item.Payload);
                CheckReferenceOutputSize(totalBytes += canonical.Length);
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(canonical), item.Digest))
                    return null;
                results.Add(new(item.Uri, canonical));
            }
            return results;
        }
        catch (Exception exception) when (IsVerificationFailure(exception))
        {
            return null;
        }
    }

    private static string[] BindStreamTargetIds(IReadOnlyList<string> targetIds)
    {
        ArgumentNullException.ThrowIfNull(targetIds);
        if (targetIds.Count is < 1 or > MaxReferences)
            throw new CryptographicException("Expected 1 to 16 streaming reference IDs.");
        var ordered = new string[targetIds.Count];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < ordered.Length; i++)
        {
            string id = targetIds[i];
            ArgumentNullException.ThrowIfNull(id);
            if (id.Length > 256 || !seen.Add(id))
                throw new CryptographicException("Expected distinct IDs of up to 256 characters.");
            ordered[i] = XmlConvert.VerifyNCName(id);
        }
        return ordered;
    }

    private static (Dictionary<string, XmlElement> Payloads, XmlElement? Signature) ScanSameDocumentStream(
        Stream input, string[] orderedIds, XmlWriter? output, RSA? signingKey)
    {
        using var reader = CreateStreamingReader(input);
        var text = new char[4096];
        var targets = new HashSet<string>(orderedIds, StringComparer.Ordinal);
        var payloads = new Dictionary<string, XmlElement>(StringComparer.Ordinal);
        int remaining = MaxStreamPayloadBytes;
        XmlElement? signature = null;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                var (target, sig) = InspectStreamElement(reader, targets);
                if (sig)
                {
                    if (output is not null || signature is not null || reader.Depth != 1 || target is not null)
                        throw new CryptographicException("Expected a single Signature beside the referenced children.");
                    signature = CaptureStreamingElement(reader, text, MaxStreamSignatureBytes, InspectNested, out _);
                    continue;
                }
                if (target is not null)
                {
                    if (payloads.ContainsKey(target) || reader.Depth != 1 ||
                        (reader.NamespaceURI == Ds && reader.LocalName == "Manifest"))
                        throw new CryptographicException("Expected a unique ID on a direct payload child.");
                    var payload = CaptureStreamingElement(reader, text,
                        Math.Min(remaining, XmlDomLimits.MaxCharacters), InspectNested, out int bytes);
                    remaining -= bytes;
                    payloads.Add(target, payload);
                    if (output is not null)
                        payload.WriteTo(output);
                    continue;
                }
            }
            if (output is null)
                continue;
            if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == 0)
            {
                if (payloads.Count != targets.Count)
                    throw new CryptographicException("A referenced child was not found.");
                CreateStreamSignature(payloads, signingKey!, orderedIds).WriteTo(output);
            }
            CopyStreamNode(reader, output, text);
        }
        if (payloads.Count != targets.Count || (output is null && signature is null))
            throw new CryptographicException("Missing a referenced child or Signature.");
        return (payloads, signature);

        void InspectNested(XmlReader nested)
        {
            if (InspectStreamElement(nested, targets) != (null, false))
                throw new CryptographicException("Unexpected matching ID or nested Signature.");
        }
    }

    private static XmlElement CaptureStreamingElement(XmlReader reader, char[] text, int limit,
        Action<XmlReader> inspectNested, out int bytes)
    {
        int depth = reader.Depth;
        bool empty = reader.IsEmptyElement;
        using var buffer = new MemoryStream();
        using (var capture = CreateStreamingWriter(buffer, limit))
        {
            CopyStreamNode(reader, capture, text);
            while (!empty && reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                    inspectNested(reader);
                CopyStreamNode(reader, capture, text);
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    break;
            }
        }
        bytes = (int)buffer.Length;
        return LoadReferenceDocument(buffer.ToArray()).DocumentElement!;
    }

    private static (string? Target, bool Signature) InspectStreamElement(XmlReader reader, HashSet<string>? targets = null)
    {
        if (reader.Depth >= MaxStreamDepth || reader.AttributeCount > MaxStreamAttributes)
            throw new CryptographicException("XML exceeds the streaming depth or attribute limit.");
        bool signature = reader.NamespaceURI == Ds && reader.LocalName == "Signature";
        string? target = null;
        while (reader.MoveToNextAttribute())
        {
            if (reader.NamespaceURI == Xmlns && reader.Value.Length != 0)
                CanonicalXmlBase.VerifyAbsoluteNamespaceUri(reader.Value);
            if (targets is null || !IsIdAttribute(reader.LocalName, reader.NamespaceURI) || !targets.Contains(reader.Value))
                continue;
            if (target is not null)
                throw new CryptographicException("Expected only one selected ID per payload element.");
            target = reader.Value;
        }
        reader.MoveToElement();
        return (target, signature);
    }

    private static XmlElement CreateStreamSignature(Dictionary<string, XmlElement> payloads, RSA key, string[] orderedIds)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var signature = Add(document, "Signature");
        Declare(signature, "ds", Ds);
        var signedInfo = Add(signature, "SignedInfo");
        var canonicalization = AddAlgorithm(signedInfo, "CanonicalizationMethod", Exclusive);
        AddAlgorithm(signedInfo, "SignatureMethod", RsaSha256);
        long totalBytes = 0;
        foreach (string id in orderedIds)
        {
            var reference = Add(signedInfo, "Reference");
            reference.SetAttribute("URI", "#" + id);
            AddAlgorithm(Add(reference, "Transforms"), "Transform", Exclusive);
            AddAlgorithm(reference, "DigestMethod", Sha256);
            byte[] canonical = CanonicalizeStreamPayload(payloads[id]);
            CheckReferenceOutputSize(totalBytes += canonical.Length);
            Add(reference, "DigestValue").InnerText = Convert.ToBase64String(SHA256.HashData(canonical));
        }
        WriteSignatureValue(key, signedInfo, canonicalization, Add(signature, "SignatureValue"));
        return signature;
    }

    private static byte[] CanonicalizeStreamPayload(XmlElement payload) =>
        CanonicalizeComplete(payload.OwnerDocument, payload, new(Exclusive), reference: true);

    private static void CopyStreamNode(XmlReader reader, XmlWriter writer, char[] text, XmlWriter? mirror = null,
        bool keepMirrorElementOpen = false)
    {
        if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace)
        {
            int count;
            while ((count = reader.ReadValueChunk(text, 0, text.Length)) != 0)
            {
                if (reader.Depth == 0)
                {
                    string whitespace = new(text, 0, count);
                    writer.WriteWhitespace(whitespace);
                    mirror?.WriteWhitespace(whitespace);
                }
                else
                {
                    writer.WriteChars(text, 0, count);
                    mirror?.WriteChars(text, 0, count);
                }
            }
            return;
        }

        CopyStreamMarkup(reader, writer, keepElementOpen: false);
        if (mirror is not null)
            CopyStreamMarkup(reader, mirror, keepMirrorElementOpen);
    }

    private static void CopyStreamMarkup(XmlReader reader, XmlWriter writer, bool keepElementOpen)
    {
        switch (reader.NodeType)
        {
            case XmlNodeType.Element:
                writer.WriteStartElement(reader.Prefix, reader.LocalName, reader.NamespaceURI);
                while (reader.MoveToNextAttribute())
                    writer.WriteAttributeString(reader.Prefix, reader.LocalName, reader.NamespaceURI, reader.Value);
                reader.MoveToElement();
                if (reader.IsEmptyElement && !keepElementOpen)
                    writer.WriteEndElement();
                break;
            case XmlNodeType.EndElement:
                writer.WriteFullEndElement();
                break;
            case XmlNodeType.Comment:
                writer.WriteComment(reader.Value);
                break;
            case XmlNodeType.ProcessingInstruction:
                writer.WriteProcessingInstruction(reader.Name, reader.Value);
                break;
        }
    }

    private static XmlReader CreateStreamingReader(Stream input) => XmlReader.Create(input, new XmlReaderSettings
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = MaxStreamDocumentSize
    });

    private static XmlWriter CreateStreamingWriter(Stream output, int limit,
        ConformanceLevel conformance = ConformanceLevel.Document) =>
        XmlWriter.Create(new LimitedXmlOutput(output, limit), new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            ConformanceLevel = conformance,
            OmitXmlDeclaration = true,
            NewLineHandling = NewLineHandling.Entitize,
            WriteEndDocumentOnClose = false
        });

    private sealed class LimitedXmlOutput(Stream output, int remaining) : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => output.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => output.Flush();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length > remaining)
                throw new CryptographicException("Serialized XML exceeds the streaming byte limit.");
            output.Write(buffer);
            remaining -= buffer.Length;
        }
    }
}
