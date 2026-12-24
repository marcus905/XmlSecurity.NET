using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class OctetTransitionTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Ns = "urn:xmlsecurity:transition";
    private const string Attachment = "attachments/transition.xml";
    private const string XPath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    private const string Exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private const string Left = "<d:Keep xmlns=\"urn:default\" xmlns:d=\"" + Ns + "\" xmlns:q=\"urn:q\" n=\"1\">left";
    private const string Right = "<d:Cleared xmlns=\"\">gap</d:Cleared></d:Keep>" +
        "<d:Keep xmlns=\"urn:default\" xmlns:d=\"" + Ns + "\" xmlns:q=\"urn:q:changed\" n=\"2\" q:attribute=\"yes\">right</d:Keep>";

    [Fact]
    public void VerifiesSantuarioTransitionsAndExactDiscontiguousExclusiveBytes()
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "transitions-santuario-key.pem")));
        using var signed = File.OpenRead(Path.Combine(Fixtures, "transitions-santuario.xml"));

        AssertTransitions(DomXmlSignature.Verify(ReadSignature(signed), key, ReadAttachment()));
    }

    [Fact]
    public void SignsDecodedAndDetachedXmlWithExclusiveNodeSetCanonicalization()
    {
        using var key = RSA.Create(2048);
        using var unsigned = File.OpenRead(Path.Combine(Fixtures, "transitions-unsigned.xml"));
        var select = new XmlSignatureTransform(XPath, new("ancestor-or-self::p:Keep",
            new Dictionary<string, string> { ["p"] = Ns }));
        var withComments = new XmlSignatureTransform(Exclusive + "WithComments") { InclusivePrefixList = "#default q" };
        var withoutComments = new XmlSignatureTransform(Exclusive) { InclusivePrefixList = "#default q" };
        var supplied = ReadAttachment();

        byte[] xml = DomXmlSignature.SignReferences(unsigned, key,
        [
            new("#encoded") { Transforms = [new(Ds + "base64"), select, withComments] },
            new(Attachment) { Transforms = [select, withoutComments] },
            new("#native") { Transforms = [select, withComments] }
        ], supplied);

        using var signed = new MemoryStream(xml);
        var signature = ReadSignature(signed);
        AssertTransitions(DomXmlSignature.Verify(signature, key, supplied));
        supplied[Attachment] = "<!DOCTYPE r [<!ENTITY x 'test'>]><r>&x;</r>"u8.ToArray();
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Theory]
    [InlineData("doctype", true)]
    [InlineData("characters", true)]
    [InlineData("depth", false)]
    [InlineData("nodes", false)]
    public void RejectsOverLimitOrDtdXmlInOctetTransitions(string variant, bool xmlError)
    {
        string payload = variant switch
        {
            "doctype" => "<!DOCTYPE r [<!ENTITY x 'test'>]><r>&x;</r>",
            "characters" => "<r>" + new string('x', 1_000_001) + "</r>",
            "depth" => string.Concat(Enumerable.Repeat("<a>", 130)) + string.Concat(Enumerable.Repeat("</a>", 130)),
            "nodes" => "<r>" + string.Concat(Enumerable.Repeat("<a/>", 33_000)) + "</r>",
            _ => throw new InvalidOperationException()
        };
        using var key = RSA.Create(2048);
        using var unsigned = new MemoryStream("<r/>"u8.ToArray());
        var supplied = new Dictionary<string, ReadOnlyMemory<byte>> { [Attachment] = Encoding.UTF8.GetBytes(payload) };

        var exception = Record.Exception(() => DomXmlSignature.SignReferences(unsigned, key,
            [new(Attachment) { Transforms = [new(XPath, new("true()"))] }], supplied));

        if (xmlError)
            Assert.IsType<XmlException>(exception);
        else
            Assert.IsType<CryptographicException>(exception);
    }

    [Fact]
    public void RejectsHereAndEnvelopedTransformsOnSeparateParsedDocument()
    {
        using var key = RSA.Create(2048);
        using var unsigned = new MemoryStream("<r/>"u8.ToArray());
        var supplied = new Dictionary<string, ReadOnlyMemory<byte>> { [Attachment] = "<payload/>"u8.ToArray() };
        Assert.Throws<CryptographicException>(() => DomXmlSignature.SignReferences(unsigned, key,
            [new(Attachment) { Transforms = [new(XPath, new("count(here()) = 1"))] }], supplied));

        unsigned.Position = 0;
        Assert.Throws<CryptographicException>(() => DomXmlSignature.SignReferences(unsigned, key,
            [new(Attachment) { Transforms = [new(XPath, new("true()")), new(Ds + "enveloped-signature")] }], supplied));
    }

    [Fact]
    public void ExclusiveCanonicalizationKeepsAnIndependentlySelectedInclusiveNamespaceAtItsOwner()
    {
        using var key = RSA.Create(2048);
        using var unsigned = new MemoryStream("<r xmlns:p='urn:test'><omitted><left/><right/></omitted></r>"u8.ToArray());
        var select = new XmlSignatureTransform(XPath, new("self::left or (name() = 'p' and parent::right)"));
        var canonicalize = new XmlSignatureTransform(Exclusive) { InclusivePrefixList = "p" };

        byte[] xml = DomXmlSignature.SignReferences(unsigned, key,
            [new("") { Transforms = [select, canonicalize] }]);

        using var signed = new MemoryStream(xml);
        var references = Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(
            DomXmlSignature.Verify(ReadSignature(signed), key));
        AssertReference(Assert.Single(references), "", "<left></left> xmlns:p=\"urn:test\"");
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> ReadAttachment() => new()
    {
        [Attachment] = File.ReadAllBytes(Path.Combine(Fixtures, "transitions-content.xml"))
    };

    private static XmlElement ReadSignature(Stream input)
    {
        using var reader = XmlReader.Create(input);
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        return (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
    }

    private static void AssertTransitions(IReadOnlyList<VerifiedXmlReference>? references)
    {
        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(references),
            decoded => AssertReference(decoded, "#encoded", Left + "<!--retain-->" + Right),
            detached => AssertReference(detached, Attachment, Left + Right),
            native => AssertReference(native, "#native", Left + Right));
    }

    private static void AssertReference(VerifiedXmlReference reference, string uri, string octets)
    {
        Assert.Equal(uri, reference.Uri);
        Assert.Equal(octets, Encoding.UTF8.GetString(reference.CanonicalOctets.Span));
    }
}
