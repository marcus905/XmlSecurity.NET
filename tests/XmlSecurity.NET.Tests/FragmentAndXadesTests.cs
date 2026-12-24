using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class FragmentAndXadesTests
{
    private const string XadesNamespace = "http://uri.etsi.org/01903/v1.3.2#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Fact]
    public void FragmentKeepsOriginalXPathContextAndLimitsInputToIdSubtree()
    {
        using var key = LoadFragmentKey();
        using var xml = ChangeFixture("fragment-reference.xml", document =>
        {
            var unsigned = document.CreateElement("Unsigned");
            unsigned.InnerText = "outside the ID subtree";
            document.DocumentElement!.PrependChild(unsigned);
        });

        Assert.Equal(
            "<t:Payload xmlns:t=\"urn:xmlsecurity:test\" Id=\"payload\">42</t:Payload>",
            Decode(SameDocumentVerifier.VerifyReference(xml, key)));
    }

    [Theory]
    [InlineData("Id", "")]
    [InlineData("ID", "")]
    [InlineData("id", "")]
    [InlineData("xml:id", "http://www.w3.org/XML/1998/namespace")]
    public void RejectsDuplicateIdOutsideTheSignedSubtree(string name, string namespaceUri)
    {
        using var key = LoadFragmentKey();
        using var xml = ChangeFixture("fragment-reference.xml", document =>
        {
            var duplicate = document.CreateElement("Unsigned");
            var id = document.CreateAttribute(name, namespaceUri);
            id.Value = "payload";
            duplicate.Attributes.Append(id);
            document.DocumentElement!.PrependChild(duplicate);
        });

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void RejectsMissingId()
    {
        using var key = LoadFragmentKey();
        using var xml = ChangeFixture("fragment-reference.xml", document =>
            ((XmlElement)document.GetElementsByTagName("Payload", "urn:xmlsecurity:test")[0]!).RemoveAttribute("Id"));

        Assert.Null(SameDocumentVerifier.VerifyReference(xml, key));
    }

    [Fact]
    public void VerifiesDssBaselineBAndReturnsTheAuthenticatedObject()
    {
        using var certificate = LoadXadesCertificate();
        using var xml = File.OpenRead(Path.Combine(Fixtures, "xades-baseline-b.xml"));

        byte[]? verified = XadesVerifier.VerifySameDocument(xml, certificate);

        Assert.Equal(
            "<ds:Object xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"payload-object\">" +
            "<t:Payload xmlns:t=\"urn:xmlsecurity:test\">84</t:Payload></ds:Object>",
            Decode(verified));
        xml.Position = 0;
        Assert.Equal(verified, SameDocumentVerifier.VerifyXadesPayload(xml, certificate));
    }

    [Fact]
    public void VerifiesDssEnvelopedBaselineBWithSha512AndCanonicalXml11()
    {
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(
            Path.Combine(Fixtures, "xades-enveloped-sha512.cer"));
        using var xml = File.OpenRead(Path.Combine(Fixtures, "xades-enveloped-sha512.xml"));

        Assert.Equal("<t:Payload xmlns:t=\"urn:xmlsecurity:test\">84</t:Payload>",
            Decode(SameDocumentVerifier.VerifyXadesPayload(xml, certificate)));
    }

    [Theory]
    [InlineData("Payload", "urn:xmlsecurity:test", "85")]
    [InlineData("SigningTime", XadesNamespace, "2020-01-01T00:00:00Z")]
    public void RejectsDigestMismatchInEitherXadesReference(string name, string namespaceUri, string replacement)
    {
        using var certificate = LoadXadesCertificate();
        using var xml = ChangeFixture("xades-baseline-b.xml", document =>
            document.GetElementsByTagName(name, namespaceUri)[0]!.InnerText = replacement);

        Assert.Null(SameDocumentVerifier.VerifyXadesPayload(xml, certificate));
    }

    [Fact]
    public void RejectsQualifyingPropertiesTargetingAnotherElement()
    {
        using var certificate = LoadXadesCertificate();
        using var xml = ChangeFixture("xades-baseline-b.xml", document =>
            ((XmlElement)document.GetElementsByTagName("QualifyingProperties", XadesNamespace)[0]!)
                .SetAttribute("Target", "#payload-object"));

        Assert.Null(SameDocumentVerifier.VerifyXadesPayload(xml, certificate));
    }

    [Fact]
    public void RejectsDifferentCertificateWithTheSamePublicKey()
    {
        using var certificate = LoadXadesCertificate();
        using var publicKey = certificate.GetRSAPublicKey()!;
        using var issuer = RSA.Create(2048);
        var request = new CertificateRequest("CN=Different fixture", publicKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var different = request.Create(new X500DistinguishedName("CN=Fixture issuer"),
            X509SignatureGenerator.CreateForRSA(issuer, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
        using var xml = ChangeFixture("xades-baseline-b.xml", document =>
            document.GetElementsByTagName("X509Certificate", "http://www.w3.org/2000/09/xmldsig#")[0]!.InnerText =
                Convert.ToBase64String(different.RawData));

        Assert.Null(SameDocumentVerifier.VerifyXadesPayload(xml, different));
    }

    private static string Decode(byte[]? verified) =>
        Encoding.UTF8.GetString(Assert.IsType<byte[]>(verified));

    private static RSA LoadFragmentKey()
    {
        var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "fragment-key.pem")));
        return key;
    }

    private static X509Certificate2 LoadXadesCertificate() =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, "xades-certificate.cer"));

    private static MemoryStream ChangeFixture(string fixture, Action<XmlDocument> change)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(Path.Combine(Fixtures, fixture));
        change(document);
        return new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
    }
}
