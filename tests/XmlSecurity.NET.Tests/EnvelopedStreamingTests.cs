using System.Security.Cryptography;
using System.Text;
using System.Xml;
using ForwardEnvelope = XmlSecurity.NET.Tests.SameDocumentStreamingTests.ForwardEnvelope;

namespace XmlSecurity.NET.Tests;

public class EnvelopedStreamingTests
{
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Fact]
    public void VerifiesSantuarioFixtureAndReleasesExactAuthenticatedCanonicalBytes()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "enveloped-stream-santuario-key.pem")));
        string xml = File.ReadAllText(Path.Combine(Fixtures, "enveloped-stream-santuario.xml"));
        using var source = new ForwardEnvelope(xml, 0, "");
        using var canonical = new MemoryStream();
        Assert.True(DomXmlSignature.VerifyEnvelopedStream(source, key, canonical));
        Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, "enveloped-stream-expected.c14n")), canonical.ToArray());
        Assert.True(source.CanRead);
        Assert.True(canonical.CanWrite);

        using var tampered = Utf8(xml.Replace("<?after keep?>", "<?after changed?>"));
        using var rejected = new MemoryStream();
        Assert.False(DomXmlSignature.VerifyEnvelopedStream(tampered, key, rejected));
        Assert.Equal(0, rejected.Length);
        using var editedComment = Utf8(xml.Replace("excluded prolog", "comment changed"));
        Assert.True(DomXmlSignature.VerifyEnvelopedStream(editedComment, key));
    }

    [Fact]
    public void SignsAndVerifiesAForwardOnlyDocumentLargerThanTheDomBudget()
    {
        using var key = RSA.Create(2048);
        using var unsigned = new ForwardEnvelope("<root>", 3_000_000, "</root>");
        using var signed = new MemoryStream();
        DomXmlSignature.SignEnvelopedStream(unsigned, signed, key);
        Assert.True(unsigned.CanRead);
        Assert.True(signed.CanWrite);

        using var forward = new ForwardEnvelope(Encoding.UTF8.GetString(signed.ToArray()), 0, "");
        Assert.True(DomXmlSignature.VerifyEnvelopedStream(forward, key));
        using var oversized = new ForwardEnvelope("<root>", 16_000_001, "</root>");
        Assert.Throws<CryptographicException>(() => DomXmlSignature.SignEnvelopedStream(oversized, Stream.Null, key));
    }

    [Fact]
    public void AcceptsTheContainingSignatureAtEitherEndAndRejectsAnAdditionalSignature()
    {
        using var key = RSA.Create(2048);
        using var unsigned = Utf8("<r><a/>text<b/></r>");
        using var signed = new MemoryStream();
        DomXmlSignature.SignEnvelopedStream(unsigned, signed, key);
        signed.Position = 0;
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(signed);
        var root = document.DocumentElement!;
        var signature = root.LastChild!;
        root.PrependChild(signature);

        using var first = Utf8(document.OuterXml);
        Assert.True(DomXmlSignature.VerifyEnvelopedStream(first, key));
        root.AppendChild(signature.CloneNode(deep: true));
        using var second = Utf8(document.OuterXml);
        Assert.False(DomXmlSignature.VerifyEnvelopedStream(second, key));
    }

    [Fact]
    public void SignsAnEmptyRootAndRejectsDtds()
    {
        using var key = RSA.Create(2048);
        using var empty = Utf8("<empty xmlns='urn:empty'/>");
        using var signed = new MemoryStream();
        DomXmlSignature.SignEnvelopedStream(empty, signed, key);
        signed.Position = 0;
        using var canonical = new MemoryStream();
        Assert.True(DomXmlSignature.VerifyEnvelopedStream(signed, key, canonical));
        Assert.Equal("<empty xmlns=\"urn:empty\"></empty>"u8.ToArray(), canonical.ToArray());
        using var dtd = Utf8("<!DOCTYPE empty><empty/>");
        Assert.Throws<XmlException>(() => DomXmlSignature.SignEnvelopedStream(dtd, Stream.Null, key));
    }

    private static MemoryStream Utf8(string xml) => new(Encoding.UTF8.GetBytes(xml));
}
