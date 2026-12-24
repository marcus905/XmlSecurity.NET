using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class TransformChainTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Ns = "urn:xmlsecurity:transforms";
    private const string XPath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    private const string Attachment = "attachments/double.b64";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private const string CanonicalIslands =
        "<d:Keep xmlns:d=\"" + Ns + "\" n=\"1\" xml:base=\"top/\" xml:id=\"scope\">left</d:Keep>" +
        "<d:Keep xmlns:d=\"" + Ns + "\" n=\"2\" xml:base=\"branch/\" xml:id=\"scope\" xml:lang=\"fr\">right</d:Keep>";
    private const string CanonicalSubtree =
        "<d:Plain xmlns:d=\"" + Ns + "\" Id=\"unfiltered\" xml:base=\"top/\" xml:id=\"scope\">onetwo</d:Plain>";

    [Fact]
    public void VerifiesSantuarioChainsAndExactImplicitCanonicalBytes()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "chains-santuario-key.pem")));
        using var signed = File.OpenRead(Path.Combine(Fixtures, "chains-santuario.xml"));

        AssertChainReferences(DomXmlSignature.Verify(ReadSignature(signed), key, ReadAttachment()));
    }

    [Fact]
    public void SignsOrderedChainsWithImplicitCanonicalization()
    {
        using var key = RSA.Create(2048);
        using var unsigned = File.OpenRead(Path.Combine(Fixtures, "chains-unsigned.xml"));
        var namespaces = new Dictionary<string, string> { ["p"] = Ns, ["ds"] = Ds };
        var supplied = ReadAttachment();
        var decode = new XmlSignatureTransform(Ds + "base64");

        byte[] xml = DomXmlSignature.SignReferences(unsigned, key,
        [
            new("") { Transforms =
            [
                new(Ds + "enveloped-signature"),
                new(XPath, new("ancestor-or-self::p:Keep or ancestor-or-self::ds:Signature", namespaces))
            ] },
            new("#unfiltered") { Transforms = [] },
            new("#doubleencoded") { Transforms =
            [
                new(XPath, new("self::text()[parent::p:Chunk]", namespaces)),
                decode,
                decode
            ] },
            new(Attachment) { Transforms = [decode, decode] }
        ], supplied);

        using var signed = new MemoryStream(xml);
        var signature = ReadSignature(signed);
        var references = signature.GetElementsByTagName("Reference", Ds);
        Assert.Equal(0, ((XmlElement)references[1]!).GetElementsByTagName("Transforms", Ds).Count);
        AssertChainReferences(DomXmlSignature.Verify(signature, key, supplied));
        supplied[Attachment] = "QQ=="u8.ToArray();
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Fact]
    public void ImplicitCanonicalizationKeepsAnIndependentlySelectedAttribute()
    {
        using var key = RSA.Create(2048);
        using var unsigned = new MemoryStream("<r><omitted a='selected'/></r>"u8.ToArray());

        byte[] xml = DomXmlSignature.SignReferences(unsigned, key,
            [new("") { Transforms = [new(XPath, new("name() = 'a' and parent::omitted"))] }]);

        using var signed = new MemoryStream(xml);
        var references = Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(
            DomXmlSignature.Verify(ReadSignature(signed), key));
        AssertReference(Assert.Single(references), "", " a=\"selected\""u8.ToArray());
    }

    [Fact]
    public void RejectsInvalidXmlWhenParsingOctetsForANodeFilter()
    {
        using var key = RSA.Create(2048);
        using var unsigned = new MemoryStream("<r><encoded Id='encoded'>QQ==</encoded></r>"u8.ToArray());

        Assert.Throws<XmlException>(() => DomXmlSignature.SignReferences(unsigned, key,
            [new("#encoded") { Transforms = [new(Ds + "base64"), new(XPath, new("true()"))] }]));
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> ReadAttachment() => new()
    {
        [Attachment] = File.ReadAllBytes(Path.Combine(Fixtures, "chains-detached.b64"))
    };

    private static XmlElement ReadSignature(Stream input)
    {
        using var reader = XmlReader.Create(input);
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        return (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
    }

    private static void AssertChainReferences(IReadOnlyList<VerifiedXmlReference>? references)
    {
        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(references),
            islands => AssertReference(islands, "", Encoding.UTF8.GetBytes(CanonicalIslands)),
            subtree => AssertReference(subtree, "#unfiltered", Encoding.UTF8.GetBytes(CanonicalSubtree)),
            chunks => AssertReference(chunks, "#doubleencoded", [0, 1, 2, 255]),
            attachment => AssertReference(attachment, Attachment, [1, 2, 3, 4]));
    }

    private static void AssertReference(VerifiedXmlReference reference, string uri, byte[] octets)
    {
        Assert.Equal(uri, reference.Uri);
        Assert.Equal(octets, reference.CanonicalOctets.ToArray());
    }
}
