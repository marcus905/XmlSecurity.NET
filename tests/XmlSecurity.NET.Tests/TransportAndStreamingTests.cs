using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class TransportAndStreamingTests
{
    [Fact]
    public void WrapsAKeyForAContentFragmentAndRejectsTheWrongRecipient()
    {
        using var recipient = RSA.Create(2048);
        using var publicKey = RSA.Create();
        publicKey.ImportParameters(recipient.ExportParameters(false));
        byte[] content = "<a xmlns='urn:test'/>text<!-- note --><b/>"u8.ToArray();
        using var encrypted = new MemoryStream();
        XmlElementEncryption.EncryptContent(new MemoryStream(content), encrypted, publicKey);
        using var recovered = new MemoryStream();
        XmlElementEncryption.DecryptContent(new MemoryStream(encrypted.ToArray()), recovered, recipient);
        Assert.Equal(content, recovered.ToArray());

        using var wrong = RSA.Create(2048);
        using var rejected = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            XmlElementEncryption.DecryptContent(new MemoryStream(encrypted.ToArray()), rejected, wrong));
        Assert.Empty(rejected.ToArray());
    }

    [Fact]
    public void StreamsPayloadBeyondTheBufferedReferenceBudget()
    {
        using var key = RSA.Create(2048);
        using var input = new RepeatedByteStream(18_000_000);
        byte[] xml = DomXmlSignature.SignDetachedStreams(key, new Dictionary<string, Stream> { ["payload.bin"] = input });
        Assert.True(input.CanRead);
        var document = new XmlDocument { PreserveWhitespace = true };
        using var signed = new MemoryStream(xml);
        document.Load(signed);
        using var verified = new RepeatedByteStream(18_000_000);
        Assert.True(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key,
            new Dictionary<string, Stream> { ["payload.bin"] = verified }));
        Assert.True(verified.CanRead);
        using var shortPayload = new RepeatedByteStream(17_999_999);
        Assert.False(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key,
            new Dictionary<string, Stream> { ["payload.bin"] = shortPayload }));
    }

    [Fact]
    public void StreamingVerifierAcceptsSantuarioDetachedSignature()
    {
        string fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(fixtures, "detached-santuario-key.pem")));
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(Path.Combine(fixtures, "detached-santuario.xml"));
        using var xml = File.OpenRead(Path.Combine(fixtures, "detached-payload.xml"));
        using var binary = File.OpenRead(Path.Combine(fixtures, "detached-payload.bin"));
        var content = new Dictionary<string, Stream>
        {
            ["attachments/payload.xml"] = xml,
            ["https://example.invalid/attachments/payload.bin"] = binary
        };
        using var wrong = RSA.Create(2048);
        Assert.False(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, wrong, content));
        Assert.Equal(0, xml.Position);
        Assert.Equal(0, binary.Position);
        Assert.True(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key, content));
    }

    [Fact]
    public void StreamingVerifierChecksSantuarioBase64AndRawReferences()
    {
        string fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(fixtures, "detached-stream-santuario-key.pem")));
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(Path.Combine(fixtures, "detached-stream-santuario.xml"));
        using var xml = File.OpenRead(Path.Combine(fixtures, "detached-payload.xml"));
        byte[] source = File.ReadAllBytes(Path.Combine(fixtures, "detached-stream.b64"));
        using var encoded = new MemoryStream(source);
        var content = new Dictionary<string, Stream>
        {
            ["attachments/payload.xml"] = xml,
            ["https://example.invalid/attachments/payload.bin"] = encoded
        };
        using var wrong = RSA.Create(2048);
        Assert.False(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, wrong, content));
        Assert.Equal(0, xml.Position);
        Assert.Equal(0, encoded.Position);
        Assert.True(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key, content));
        Assert.Equal(encoded.Length, encoded.Position);

        xml.Position = 0;
        using var splitPadding = new MemoryStream(Encoding.ASCII.GetBytes(new string(' ', 8177))
            .Concat(source).ToArray());
        content["https://example.invalid/attachments/payload.bin"] = splitPadding;
        Assert.True(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key, content));

        xml.Position = 0;
        using var trailingData = new MemoryStream([.. source, (byte)'A']);
        content["https://example.invalid/attachments/payload.bin"] = trailingData;
        Assert.False(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key, content));
    }

    [Fact]
    public void Base64DigestMatchesDecodedBytesAcrossShortReadsAndLargeForwardOnlyStreams()
    {
        const string uri = "payload.b64";
        const int decodedLength = 18_000_003;
        using var key = RSA.Create(2048);
        using var input = new RepeatedByteStream(decodedLength / 3 * 4, (byte)'A', maxRead: 4097);
        byte[] xml = DomXmlSignature.SignDetachedStreams(key, new Dictionary<string, Stream> { [uri] = input }, [uri]);
        var document = new XmlDocument { PreserveWhitespace = true };
        using var signed = new MemoryStream(xml);
        document.Load(signed);
        using var decoded = new RepeatedByteStream(decodedLength);
        Assert.Equal(Convert.ToBase64String(SHA256.HashData(decoded)),
            document.GetElementsByTagName("DigestValue", "http://www.w3.org/2000/09/xmldsig#")[0]!.InnerText);

        using var verify = new RepeatedByteStream(decodedLength / 3 * 4, (byte)'A', maxRead: 4095);
        Assert.True(DomXmlSignature.VerifyDetachedStreams(document.DocumentElement!, key,
            new Dictionary<string, Stream> { [uri] = verify }));
        Assert.True(input.CanRead);
        Assert.True(verify.CanRead);
    }

    [Theory]
    [InlineData("AAA")]
    [InlineData("A===")]
    [InlineData("AA==AAAA")]
    public void StreamingSignerRejectsMalformedBase64(string malformed)
    {
        using var key = RSA.Create(2048);
        const string uri = "payload.b64";
        // Align the padded quartet with the end of one read so following data arrives on the next read.
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(new string('A', 8188) + malformed));
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignDetachedStreams(key, new Dictionary<string, Stream> { [uri] = stream }, [uri]));
    }

    private sealed class RepeatedByteStream(int remaining, byte value = 0, int maxRead = int.MaxValue) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            int length = Math.Min(remaining, Math.Min(buffer.Length, maxRead));
            buffer[..length].Fill(value);
            remaining -= length;
            return length;
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
