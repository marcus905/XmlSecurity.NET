using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace XmlSecurity.NET.Tests;

public class DetachedXadesTests
{
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private const string Xml = "detached-payload.xml";
    private const string Binary = "detached-payload.bin";

    [Fact]
    public void VerifiesBothDssPayloadsAndRejectsChangedOrMissingContent()
    {
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, "xades-detached.cer"));
        byte[] xml = File.ReadAllBytes(Path.Combine(Fixtures, "xades-detached.xml"));
        var content = ReadPayloads();

        var results = XadesVerifier.VerifyDetached(new MemoryStream(xml), certificate, content);
        AssertPayloads(results, content);

        content.Remove(Xml);
        Assert.Null(XadesVerifier.VerifyDetached(new MemoryStream(xml), certificate, content));
        content[Xml] = new byte[] { 1 };
        Assert.Null(XadesVerifier.VerifyDetached(new MemoryStream(xml), certificate, content));
        Assert.Null(SameDocumentVerifier.VerifyXadesPayload(new MemoryStream(xml), certificate));
    }

    [Fact]
    public void VerifiesDssSingleBinaryPayloadWithSha384()
    {
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(
            Path.Combine(Fixtures, "xades-detached-single.cer"));
        using var xml = File.OpenRead(Path.Combine(Fixtures, "xades-detached-single.xml"));
        var content = new Dictionary<string, ReadOnlyMemory<byte>>
        {
            [Binary] = File.ReadAllBytes(Path.Combine(Fixtures, Binary))
        };
        AssertPayloads(XadesVerifier.VerifyDetached(xml, certificate, content), content);

        xml.Position = 0;
        var wrongUri = new Dictionary<string, ReadOnlyMemory<byte>> { [Binary.ToUpperInvariant()] = content[Binary] };
        Assert.Null(XadesVerifier.VerifyDetached(xml, certificate, wrongUri));
    }

    [Fact]
    public void SignsAndVerifiesStandaloneXadesWithMultiplePayloads()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Detached", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var signer = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var certificate = X509CertificateLoader.LoadCertificate(signer.RawData);
        var content = ReadPayloads();
        var payloads = new Dictionary<string, XadesDetachedPayload>
        {
            [Xml] = new(content[Xml], "application/xml"),
            [Binary] = new(content[Binary])
        };

        using var signed = new MemoryStream(XadesSigner.SignDetached(payloads, signer, now));
        AssertPayloads(XadesVerifier.VerifyDetached(signed, certificate, content), content);
        Assert.True(signed.CanRead);
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> ReadPayloads() => new()
    {
        [Xml] = File.ReadAllBytes(Path.Combine(Fixtures, Xml)),
        [Binary] = File.ReadAllBytes(Path.Combine(Fixtures, Binary))
    };

    private static void AssertPayloads(IReadOnlyList<VerifiedXmlReference>? references,
        Dictionary<string, ReadOnlyMemory<byte>> expected)
    {
        Assert.NotNull(references);
        Assert.Equal(expected.Keys, references.Select(reference => reference.Uri));
        foreach (var reference in references)
            Assert.Equal(expected[reference.Uri].ToArray(), reference.CanonicalOctets.ToArray());
    }
}
