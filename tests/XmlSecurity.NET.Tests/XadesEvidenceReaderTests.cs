using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XadesEvidenceReaderTests
{
    private const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    private const string Xades141 = "http://uri.etsi.org/01903/v1.4.1#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("xades-lt-crl", true)]
    [InlineData("xades-lt-ocsp", false)]
    public void ReadsDssLongTermEvidenceWithExactEncapsulatedBytes(string name, bool crl)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        var evidence = XadesEvidenceReader.ReadLongTermEvidence(source);
        Assert.NotNull(evidence);
        Assert.NotEmpty(evidence.SignatureId);
        var timestamp = Assert.Single(evidence.SignatureTimestamps);
        Assert.NotNull(timestamp.Id);
        var token = Assert.Single(timestamp.Tokens);
        Assert.Equal("2.16.840.1.101.3.4.2.3", token.HashAlgorithmOid);
        Assert.Equal(64, token.MessageImprint.Length);
        var validation = evidence.SignatureValidationData;
        var timestampValidation = Assert.Single(evidence.TimestampValidationData);
        Assert.Null(timestampValidation.TimestampIndex);
        Assert.Null(timestampValidation.DeclaredUri);
        Assert.Equal(2, validation.Certificates.Count);
        Assert.Equal(2, timestampValidation.Material.Certificates.Count);
        Assert.Equal(crl ? 2 : 0, validation.CertificateRevocationLists.Count);
        Assert.Equal(crl ? 0 : 2, validation.OcspResponses.Count);
        Assert.Equal(crl ? 1 : 0, timestampValidation.Material.CertificateRevocationLists.Count);
        Assert.Equal(crl ? 0 : 1, timestampValidation.Material.OcspResponses.Count);
        var actual = new[] { token.EncodedToken }.Concat(Values(validation)).Concat(Values(timestampValidation.Material))
            .Select(value => Convert.ToHexString(SHA256.HashData(value.Span)));
        Assert.Equal(File.ReadAllLines(Path.Combine(Fixtures, name + ".sha256")), actual);
        Assert.True(source.CanRead);

        source.Position = 0;
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, name + ".cer"));
        if (crl)
            Assert.NotNull(SameDocumentVerifier.VerifyXadesPayload(source, certificate));
        else
            Assert.NotNull(XadesVerifier.VerifyDetached(source, certificate, new Dictionary<string, ReadOnlyMemory<byte>>
            {
                ["detached-payload.bin"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
            }));
    }

    [Fact]
    public void AssociatesAdjacentAndExplicitTimestampDataWithoutFollowingExternalUris()
    {
        var document = ReadFixture();
        var timestamp = Find(document, "SignatureTimeStamp");
        var data = Find(document, "TimeStampValidationData", Xades141);
        data.SetAttribute("URI", "#" + timestamp.GetAttribute("Id"));
        Assert.Equal(0, Assert.Single(Read(document)!.TimestampValidationData).TimestampIndex);

        data.SetAttribute("URI", "https://example.invalid/evidence");
        var unresolved = Assert.Single(Read(document)!.TimestampValidationData);
        Assert.Null(unresolved.TimestampIndex);
        Assert.Equal("https://example.invalid/evidence", unresolved.DeclaredUri);
        timestamp.ParentNode!.InsertAfter(data, timestamp);
        Assert.Equal(0, Assert.Single(Read(document)!.TimestampValidationData).TimestampIndex);
    }

    [Fact]
    public void RejectsWrongSignatureBindingMalformedValuesAndExcessEvidence()
    {
        var document = ReadFixture();
        Find(document, "QualifyingProperties").SetAttribute("Target", "#missing");
        Assert.Null(Read(document));

        document = ReadFixture();
        var token = Find(document, "EncapsulatedTimeStamp");
        token.InnerText = "MAA=";
        Assert.Null(Read(document));

        document = ReadFixture();
        var crl = Find(document, "EncapsulatedCRLValue");
        crl.InnerText = Find(document, "EncapsulatedX509Certificate").InnerText;
        Assert.Null(Read(document));

        document = ReadFixture();
        crl = Find(document, "EncapsulatedCRLValue");
        crl.InnerText = Convert.ToBase64String(new byte[256_001]);
        Assert.Null(Read(document));

        document = ReadFixture();
        crl = Find(document, "EncapsulatedCRLValue");
        for (int i = 0; i < 64; i++)
            crl.ParentNode!.AppendChild(crl.CloneNode(deep: true));
        Assert.Null(Read(document));
    }

    [Fact]
    public void BaselineBAndDtdDoNotReturnLongTermEvidence()
    {
        using var baseline = File.OpenRead(Path.Combine(Fixtures, "xades-enveloped.xml"));
        Assert.Null(XadesEvidenceReader.ReadLongTermEvidence(baseline));
        using var dtd = new MemoryStream("<!DOCTYPE r [<!ENTITY x 'test'>]><r>&x;</r>"u8.ToArray());
        Assert.Null(XadesEvidenceReader.ReadLongTermEvidence(dtd));
    }

    private static IEnumerable<ReadOnlyMemory<byte>> Values(XadesValidationMaterial material) =>
        material.Certificates.Concat(material.CertificateRevocationLists).Concat(material.OcspResponses);

    private static XmlDocument ReadFixture()
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, "xades-lt-crl.xml"));
        return document;
    }

    private static XmlElement Find(XmlDocument document, string name, string ns = Xades) =>
        (XmlElement)document.GetElementsByTagName(name, ns)[0]!;

    private static XadesLongTermEvidence? Read(XmlDocument document)
    {
        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        return XadesEvidenceReader.ReadLongTermEvidence(source);
    }
}
