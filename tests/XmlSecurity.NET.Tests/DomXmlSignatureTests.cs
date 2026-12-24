using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class DomXmlSignatureTests
{
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";

    [Fact]
    public void VerifiesDefaultDssEnvelopedXades()
    {
        using var certificate = LoadCertificate();
        using var input = File.OpenRead(Path.Combine(Fixtures, "xades-enveloped.xml"));

        byte[] result = Assert.IsType<byte[]>(XadesVerifier.VerifySameDocument(input, certificate));

        Assert.Equal("<t:Payload xmlns:t=\"urn:xmlsecurity:test\">84</t:Payload>", Encoding.UTF8.GetString(result));
        input.Position = 0;
        Assert.Equal(result, SameDocumentVerifier.VerifyXadesPayload(input, certificate));
    }

    [Fact]
    public void DomVerifierReturnsBothAuthenticatedReferences()
    {
        using var certificate = LoadCertificate();
        using var key = certificate.GetRSAPublicKey()!;
        var document = LoadFixture();
        var signature = (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;

        var references = DomXmlSignature.Verify(signature, key);

        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(references),
            payload => Assert.Equal("", payload.Uri),
            properties => Assert.StartsWith("#xades-", properties.Uri));
    }

    [Fact]
    public void RejectsChangeToEnvelopedPayload()
    {
        using var certificate = LoadCertificate();
        var document = LoadFixture();
        document.DocumentElement!.PrependChild(document.CreateTextNode("updated"));
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));

        Assert.Null(XadesVerifier.VerifySameDocument(input, certificate));
    }

    [Fact]
    public void RejectsSubstitutedEmbeddedCertificate()
    {
        using var certificate = LoadCertificate();
        var document = LoadFixture();
        document.GetElementsByTagName("X509Certificate", Ds)[0]!.InnerText = "AA==";
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));

        Assert.Null(SameDocumentVerifier.VerifyXadesPayload(input, certificate));
    }

    [Fact]
    public void SignsAndVerifiesEnvelopedDocumentWithPreservedTextAndNamespaceContext()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var time = DateTimeOffset.UtcNow;
        using var signingCertificate = request.CreateSelfSigned(time.AddDays(-1), time.AddDays(1));
        using var certificate = X509CertificateLoader.LoadCertificate(signingCertificate.RawData);
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(
            "<p:r xmlns:p=\"urn:test\" xmlns:unused=\"urn:unused\">one&#xD;two<!--comment--></p:r>"));

        byte[] signed = XadesSigner.SignEnveloped(input, signingCertificate, time);

        Assert.True(input.CanRead);
        using var output = new MemoryStream(signed);
        byte[] result = Assert.IsType<byte[]>(SameDocumentVerifier.VerifyXadesPayload(output, certificate));
        Assert.Equal("<p:r xmlns:p=\"urn:test\">one&#xD;two</p:r>", Encoding.UTF8.GetString(result));

        output.Position = 0;
        Assert.Throws<CryptographicException>(() => XadesSigner.SignEnveloped(output, signingCertificate, time));
    }

    private static X509Certificate2 LoadCertificate() =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, "xades-enveloped.cer"));

    private static XmlDocument LoadFixture()
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(Path.Combine(Fixtures, "xades-enveloped.xml"));
        return document;
    }
}
