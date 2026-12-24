using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XadesTimestampVerificationTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("xades-lt-crl")]
    [InlineData("xades-lt-ocsp")]
    public void VerifiesBothTechnicalResultsOnDssFixtures(string name)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        var result = Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<XadesTimestampVerification>>(
            XadesVerifier.VerifySignatureTimestamps(source)));
        Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
        Assert.True(result.TokenSignatureValid);
        Assert.Equal(0, result.TimestampIndex);
        Assert.Equal(0, result.TokenIndex);
        Assert.NotEmpty(result.TimestampId!);
        Assert.True(source.CanRead);
        using var certificate = X509CertificateLoader.LoadCertificate(result.TokenSignerCertificate!.Value.Span);
        Assert.Equal("CN=Fixture Timestamp Signer", certificate.Subject);
    }

    [Fact]
    public void WhitespaceChangeInSignatureValueBreaksImprintWhileTokenSignatureStillVerifies()
    {
        var document = ReadFixture();
        var signatureValue = Find(document, "SignatureValue", Ds);
        string original = signatureValue.InnerText;
        signatureValue.InnerText = "\n" + original;
        Assert.Equal(Convert.FromBase64String(original), Convert.FromBase64String(signatureValue.InnerText));
        var result = Verify(document);
        Assert.Equal(XadesTimestampImprintStatus.Mismatch, result.ImprintStatus);
        Assert.True(result.TokenSignatureValid);
    }

    [Fact]
    public void CorruptCmsSignatureStillReportsMatchingImprint()
    {
        var document = ReadFixture();
        var token = Find(document, "EncapsulatedTimeStamp", Xades);
        byte[] encoded = Convert.FromBase64String(token.InnerText);
        var cms = new SignedCms();
        cms.Decode(encoded);
        byte[] signature = cms.SignerInfos[0].GetSignature();
        int offset = encoded.AsSpan().IndexOf(signature);
        Assert.True(offset >= 0);
        encoded[offset] ^= 1;
        token.InnerText = Convert.ToBase64String(encoded);

        var result = Verify(document);
        Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
        Assert.False(result.TokenSignatureValid);
        Assert.Null(result.TokenSignerCertificate);
    }

    [Fact]
    public void CallerCertificateCanVerifyTokenWithNoEmbeddedSigner()
    {
        var document = ReadFixture();
        var token = Find(document, "EncapsulatedTimeStamp", Xades);
        var cms = new SignedCms();
        cms.Decode(Convert.FromBase64String(token.InnerText));
        using var signer = Assert.Single(cms.Certificates.Cast<X509Certificate2>());
        cms.RemoveCertificate(signer);
        token.InnerText = Convert.ToBase64String(cms.Encode());

        var withoutCertificate = Verify(document);
        Assert.Equal(XadesTimestampImprintStatus.Match, withoutCertificate.ImprintStatus);
        Assert.False(withoutCertificate.TokenSignatureValid);
        byte[] expected = signer.RawData;
        var result = Verify(document, new X509Certificate2Collection(signer));
        Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
        Assert.True(result.TokenSignatureValid);
        Assert.Equal(expected, result.TokenSignerCertificate!.Value.ToArray());
        Assert.Equal(expected, signer.RawData);
    }

    [Fact]
    public void UnsupportedCanonicalizationStillReportsValidTokenSignature()
    {
        var document = ReadFixture();
        var timestamp = Find(document, "SignatureTimeStamp", Xades);
        var method = (XmlElement)timestamp.GetElementsByTagName("CanonicalizationMethod", Ds)[0]!;
        method.SetAttribute("Algorithm", "urn:fixture:unsupported-canonicalization");
        var result = Verify(document);
        Assert.Equal(XadesTimestampImprintStatus.Unsupported, result.ImprintStatus);
        Assert.True(result.TokenSignatureValid);
    }

    private static XmlDocument ReadFixture()
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, "xades-lt-crl.xml"));
        return document;
    }

    private static XmlElement Find(XmlDocument document, string name, string ns) =>
        (XmlElement)document.GetElementsByTagName(name, ns)[0]!;

    private static XadesTimestampVerification Verify(XmlDocument document, X509Certificate2Collection? candidates = null)
    {
        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        return Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<XadesTimestampVerification>>(
            XadesVerifier.VerifySignatureTimestamps(source, candidates)));
    }
}
