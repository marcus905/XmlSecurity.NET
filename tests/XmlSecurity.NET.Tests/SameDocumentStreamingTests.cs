using System.Security.Cryptography;
using System.Text;

namespace XmlSecurity.NET.Tests;

public class SameDocumentStreamingTests
{
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Fact]
    public void VerifiesSantuarioFixtureAndReturnsItsExactCanonicalBytes()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "same-stream-santuario-key.pem")));
        using var source = File.OpenRead(Path.Combine(Fixtures, "same-stream-santuario.xml"));

        var verified = DomXmlSignature.VerifySameDocumentStream(source, key, "payload");
        Assert.NotNull(verified);
        Assert.Equal("#payload", verified.Uri);
        Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, "same-stream-expected.c14n")), verified.CanonicalOctets.ToArray());
        Assert.True(source.CanRead);
    }

    [Fact]
    public void VerifiesEachSantuarioReferenceInSignedInfoOrder()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "same-stream-multiple-santuario-key.pem")));
        using var source = File.OpenRead(Path.Combine(Fixtures, "same-stream-multiple-santuario.xml"));
        var verified = DomXmlSignature.VerifySameDocumentReferencesStream(source, key, ["alpha", "beta"]);
        Assert.NotNull(verified);
        Assert.Equal(new[] { "#beta", "#alpha" }, verified.Select(reference => reference.Uri));
        foreach (var reference in verified)
            Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, $"same-stream-multiple-expected-{reference.Uri[1..]}.c14n")),
                reference.CanonicalOctets.ToArray());

        source.Position = 0;
        Assert.Null(DomXmlSignature.VerifySameDocumentStream(source, key, "alpha"));
        source.Position = 0;
        Assert.Null(DomXmlSignature.VerifySameDocumentReferencesStream(source, key, ["alpha", "unsigned"]));
    }

    [Fact]
    public void SignsInCallerOrderAndRejectsLateDuplicateOrTamperedReference()
    {
        using var key = RSA.Create(2048);
        string unsigned = File.ReadAllText(Path.Combine(Fixtures, "same-stream-multiple-unsigned.xml"));
        using var source = WithLargeUnsignedSibling(unsigned, 2_000_000, "<Gap Id=\"unsigned\">");
        using var output = new MemoryStream();
        DomXmlSignature.SignSameDocumentReferencesStream(source, output, key, ["alpha", "beta"]);
        Assert.True(source.CanRead);
        string signed = Encoding.UTF8.GetString(output.ToArray());
        output.Position = 0;
        var verified = DomXmlSignature.VerifySameDocumentReferencesStream(output, key, ["beta", "alpha"]);
        Assert.NotNull(verified);
        Assert.Equal(new[] { "#alpha", "#beta" }, verified.Select(reference => reference.Uri));

        using var duplicate = Utf8(signed.Replace("<After>", "<After xml:id='beta'>"));
        Assert.Null(DomXmlSignature.VerifySameDocumentReferencesStream(duplicate, key, ["alpha", "beta"]));
        using var modified = Utf8(signed.Replace("lines</p:Text>", "changed</p:Text>"));
        Assert.Null(DomXmlSignature.VerifySameDocumentReferencesStream(modified, key, ["alpha", "beta"]));
    }

    [Fact]
    public void RejectsOverlappingReferencesAndCombinedPayloadsBeyondBudget()
    {
        using var key = RSA.Create(2048);
        using var nested = Utf8("<r><p Id='alpha'><q Id='beta'/></p></r>");
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignSameDocumentReferencesStream(nested, Stream.Null, key, ["alpha", "beta"]));
        using var aliases = Utf8("<r><p Id='alpha' xml:id='beta'/></r>");
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignSameDocumentReferencesStream(aliases, Stream.Null, key, ["alpha", "beta"]));

        string text = new('x', 810_000);
        string[] ids = ["one", "two", "three", "four", "five"];
        using var large = Utf8("<r>" + string.Concat(ids.Select(id => $"<p Id='{id}'>{text}</p>")) + "</r>");
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignSameDocumentReferencesStream(large, Stream.Null, key, ids));
    }

    [Fact]
    public void SignsAndVerifiesAForwardOnlyEnvelopeLargerThanTheDomBudget()
    {
        using var key = RSA.Create(2048);
        string unsigned = File.ReadAllText(Path.Combine(Fixtures, "same-stream-unsigned.xml"));
        using (var largeUnsigned = WithLargeUnsignedSibling(unsigned, 18_000_000))
            DomXmlSignature.SignSameDocumentStream(largeUnsigned, Stream.Null, key, "payload");

        using var output = new MemoryStream();
        using var input = Utf8(unsigned);
        DomXmlSignature.SignSameDocumentStream(input, output, key, "payload");
        Assert.True(input.CanRead);
        string signed = Encoding.UTF8.GetString(output.ToArray());
        using var largeSigned = WithLargeUnsignedSibling(signed, 18_000_000);
        var verified = DomXmlSignature.VerifySameDocumentStream(largeSigned, key, "payload");
        Assert.NotNull(verified);
        Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, "same-stream-expected.c14n")), verified.CanonicalOctets.ToArray());
        Assert.True(largeSigned.CanRead);
        using var overLimit = WithLargeUnsignedSibling(signed, 32_000_001);
        Assert.Null(DomXmlSignature.VerifySameDocumentStream(overLimit, key, "payload"));
    }

    [Fact]
    public void RejectsDuplicateIdOutsidePayloadAndChangesInsidePayload()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "same-stream-santuario-key.pem")));
        string signed = File.ReadAllText(Path.Combine(Fixtures, "same-stream-santuario.xml"));
        using var duplicate = Utf8(signed.Replace("<After>", "<After xml:id='payload'>"));
        Assert.Null(DomXmlSignature.VerifySameDocumentStream(duplicate, key, "payload"));
        using var tampered = Utf8(signed.Replace("café", "different"));
        Assert.Null(DomXmlSignature.VerifySameDocumentStream(tampered, key, "payload"));
        using var wrongTarget = Utf8(signed);
        Assert.Null(DomXmlSignature.VerifySameDocumentStream(wrongTarget, key, "another"));
    }

    [Fact]
    public void RejectsDtdOversizedPayloadAndNestedTarget()
    {
        using var key = RSA.Create(2048);
        using var dtd = Utf8("<!DOCTYPE r [<!ENTITY x 'payload'>]><r><p Id='payload'>&x;</p></r>");
        Assert.Throws<System.Xml.XmlException>(() =>
            DomXmlSignature.SignSameDocumentStream(dtd, Stream.Null, key, "payload"));
        using var oversized = new ForwardEnvelope("<r><p Id='payload'>", 1_000_001, "</p></r>");
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignSameDocumentStream(oversized, Stream.Null, key, "payload"));
        using var nested = Utf8("<r><container><p Id='payload'/></container></r>");
        Assert.Throws<CryptographicException>(() =>
            DomXmlSignature.SignSameDocumentStream(nested, Stream.Null, key, "payload"));
    }

    private static MemoryStream Utf8(string xml) => new(Encoding.UTF8.GetBytes(xml));

    private static ForwardEnvelope WithLargeUnsignedSibling(string xml, int count, string marker = "<Before>")
    {
        int offset = xml.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(offset >= 0);
        offset += marker.Length;
        return new ForwardEnvelope(xml[..offset], count, xml[offset..]);
    }

    internal sealed class ForwardEnvelope(string prefix, int count, string suffix) : Stream
    {
        private readonly byte[] prefixBytes = Encoding.UTF8.GetBytes(prefix);
        private readonly byte[] suffixBytes = Encoding.UTF8.GetBytes(suffix);
        private int prefixOffset;
        private int suffixOffset;
        private bool disposed;

        public override bool CanRead => !disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int length) => Read(buffer.AsSpan(offset, length));
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int length) => throw new NotSupportedException();

        public override int Read(Span<byte> buffer)
        {
            if (prefixOffset < prefixBytes.Length)
                return ReadPart(prefixBytes, ref prefixOffset, buffer);
            if (count > 0)
            {
                int length = Math.Min(count, buffer.Length);
                buffer[..length].Fill((byte)'x');
                count -= length;
                return length;
            }
            return ReadPart(suffixBytes, ref suffixOffset, buffer);
        }

        protected override void Dispose(bool disposing)
        {
            disposed = true;
            base.Dispose(disposing);
        }

        private static int ReadPart(byte[] bytes, ref int offset, Span<byte> destination)
        {
            int length = Math.Min(bytes.Length - offset, destination.Length);
            bytes.AsSpan(offset, length).CopyTo(destination);
            offset += length;
            return length;
        }
    }
}
