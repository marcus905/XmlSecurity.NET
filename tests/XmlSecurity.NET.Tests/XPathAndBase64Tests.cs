using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XPathAndBase64Tests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Ns = "urn:xmlsecurity:transforms";
    private const string Attachment = "attachments/payload.b64";
    private const string Islands = "<d:Keep xmlns:d=\"" + Ns + "\" seq=\"1\">left&amp;</d:Keep>" +
        "<d:Keep xmlns:d=\"" + Ns + "\" seq=\"2\" xml:lang=\"fr\">right</d:Keep>";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private static readonly byte[] Decoded = [0, 1, 2, 255];

    [Fact]
    public void VerifiesSantuarioXPathAndBase64AtEveryReference()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "transforms-santuario-key.pem")));
        using var input = File.OpenRead(Path.Combine(Fixtures, "transforms-santuario.xml"));
        var signature = ReadSignature(input);
        var supplied = ReadAttachment();

        AssertReferences(DomXmlSignature.Verify(signature, key, supplied));

        var document = signature.OwnerDocument;
        document.GetElementsByTagName("Ignore", Ns)[0]!.InnerText = "outside the XPath selection";
        AssertReferences(DomXmlSignature.Verify(signature, key, supplied));

        document.GetElementsByTagName("Keep", Ns)[0]!.InnerText = "modified signed text";
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Fact]
    public void SignsXPathAndBase64ReferencesAndRetainsOnlyTheirDigestInput()
    {
        using var key = RSA.Create(2048);
        using var input = File.OpenRead(Path.Combine(Fixtures, "transforms-unsigned.xml"));
        var namespaces = new Dictionary<string, string> { ["p"] = Ns };
        var supplied = ReadAttachment();

        byte[] bytes = DomXmlSignature.SignReferences(input, key,
        [
            new("#islands", new("ancestor-or-self::p:Keep", namespaces)),
            new("#chunks", new("self::text()[parent::p:Chunk]", namespaces), DecodeBase64: true),
            new("#whole", DecodeBase64: true),
            new(Attachment, DecodeBase64: true)
        ], supplied);

        Assert.True(input.CanRead);
        using var signed = new MemoryStream(bytes);
        var signature = ReadSignature(signed);
        AssertReferences(DomXmlSignature.Verify(signature, key, supplied));
        supplied[Attachment] = Encoding.ASCII.GetBytes("A===");
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Fact]
    public void EvaluatesXPathWithSingletonContextAndAttachedHereParameter()
    {
        using var key = RSA.Create(2048);
        using var input = File.OpenRead(Path.Combine(Fixtures, "transforms-unsigned.xml"));
        var namespaces = new Dictionary<string, string> { ["p"] = Ns };
        var filter = new XmlSignatureXPath(
            "position() = 1 and last() = 1 and local-name(here()) = 'XPath' and ancestor-or-self::p:Keep",
            namespaces);

        byte[] bytes = DomXmlSignature.SignReferences(input, key, [new("#islands", filter)]);

        using var signed = new MemoryStream(bytes);
        var references = Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(
            DomXmlSignature.Verify(ReadSignature(signed), key));
        AssertReference(Assert.Single(references), "#islands", Encoding.UTF8.GetBytes(Islands));
    }

    [Fact]
    public void RejectsSigningWhenXPathDependsOnTheFinalSignatureValue()
    {
        using var key = RSA.Create(2048);
        using var input = new MemoryStream("<Document>data</Document>"u8.ToArray());
        var filter = new XmlSignatureXPath(
            "not(ancestor-or-self::ds:Signature) or self::text()[parent::ds:SignatureValue]",
            new Dictionary<string, string> { ["ds"] = Ds });

        Assert.Throws<CryptographicException>(() => DomXmlSignature.SignReferences(input, key, [new("", filter)]));
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> ReadAttachment() => new()
    {
        [Attachment] = File.ReadAllBytes(Path.Combine(Fixtures, "transforms-detached.b64"))
    };

    private static XmlElement ReadSignature(Stream input)
    {
        using var reader = XmlReader.Create(input);
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        return (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
    }

    private static void AssertReferences(IReadOnlyList<VerifiedXmlReference>? results)
    {
        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(results),
            islands => AssertReference(islands, "#islands", Encoding.UTF8.GetBytes(Islands)),
            chunks => AssertReference(chunks, "#chunks", Decoded),
            whole => AssertReference(whole, "#whole", Decoded),
            attachment => AssertReference(attachment, Attachment, [1, 2, 3, 4]));
    }

    private static void AssertReference(VerifiedXmlReference reference, string uri, byte[] octets)
    {
        Assert.Equal(uri, reference.Uri);
        Assert.Equal(octets, reference.CanonicalOctets.ToArray());
    }
}
