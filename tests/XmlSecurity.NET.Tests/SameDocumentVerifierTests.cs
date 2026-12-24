using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class SameDocumentVerifierTests
{
    private static readonly string FixturePath = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private const string SignatureNamespace = "http://www.w3.org/2000/09/xmldsig#";

    [Fact]
    public void VerifiesJavaSignatureAndReturnsOnlyAuthenticatedOctets()
    {
        using var key = LoadPublicKey();
        using var xml = File.OpenRead(Path.Combine(FixturePath, "same-document.xml"));

        byte[]? reference = SameDocumentVerifier.VerifyReference(xml, key);

        Assert.Equal(AuthenticatedPayload, reference);
        Assert.True(xml.CanRead);
    }

    [Fact]
    public void AllowsChangesOutsideTheReferenceSelection()
    {
        using var key = LoadPublicKey();
        using var xml = ChangeDocument(document =>
        {
            var unsigned = document.CreateElement("unsigned");
            unsigned.InnerText = "outside the XPath selection";
            document.DocumentElement!.PrependChild(unsigned);
            var payload = document.GetElementsByTagName("Payload", "urn:xmlsecurity:test")[0]!;
            payload.AppendChild(document.CreateComment("empty URI dereferencing excludes comments"));
        });

        Assert.Equal(AuthenticatedPayload, SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsEditedPayload()
    {
        using var key = LoadPublicKey();
        using var xml = ChangeDocument(document =>
            document.GetElementsByTagName("Payload", "urn:xmlsecurity:test")[0]!.InnerText = "43");

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsAlteredSignedInfo()
    {
        using var key = LoadPublicKey();
        using var xml = ChangeDocument(document =>
        {
            var xpath = document.GetElementsByTagName("XPath", "http://www.w3.org/2002/06/xmldsig-filter2")[0]!;
            xpath.InnerText += " ";
        });

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsUntrustedKey()
    {
        using var key = RSA.Create(2048);
        using var xml = File.OpenRead(Path.Combine(FixturePath, "same-document.xml"));

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Theory]
    [InlineData("https://example.invalid/document")]
    [InlineData("#xpointer(/)")]
    [InlineData(null)]
    public void RejectsUrisOutsideTheProfile(string? uri)
    {
        using var key = LoadPublicKey();
        using var xml = ChangeDocument(document =>
        {
            var reference = (XmlElement)document.GetElementsByTagName("Reference", SignatureNamespace)[0]!;
            if (uri is null)
                reference.RemoveAttribute("URI");
            else
                reference.SetAttribute("URI", uri);
        });

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsAnAmbiguousSignature()
    {
        using var key = LoadPublicKey();
        using var xml = ChangeDocument(document =>
        {
            var signature = document.GetElementsByTagName("Signature", SignatureNamespace)[0]!;
            signature.ParentNode!.AppendChild(signature.CloneNode(deep: true));
        });

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsDtds()
    {
        using var key = LoadPublicKey();
        string signedXml = File.ReadAllText(Path.Combine(FixturePath, "same-document.xml"));
        string withDtd = signedXml.Insert(signedXml.IndexOf("?>", StringComparison.Ordinal) + 2, "<!DOCTYPE t:Envelope>");
        using var xml = new MemoryStream(Encoding.UTF8.GetBytes(withDtd));

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    private static byte[] AuthenticatedPayload =>
        Encoding.UTF8.GetBytes("<t:Payload xmlns:t=\"urn:xmlsecurity:test\">42</t:Payload>");

    private static RSA LoadPublicKey()
    {
        var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(FixturePath, "public-key.pem")));
        return key;
    }

    private static MemoryStream ChangeDocument(Action<XmlDocument> change)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(Path.Combine(FixturePath, "same-document.xml"));
        change(document);
        return new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
    }
}
