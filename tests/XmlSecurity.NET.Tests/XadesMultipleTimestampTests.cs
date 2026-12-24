using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XadesMultipleTimestampTests
{
    private const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    private const string Xades141 = "http://uri.etsi.org/01903/v1.4.1#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("xades-lt-multiple-crl", true)]
    [InlineData("xades-lt-multiple-ocsp", false)]
    public void ReadsExplicitLinksInReverseOrderAndKeepsEvidenceWithItsTsa(string name, bool crl)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        var evidence = XadesEvidenceReader.ReadLongTermEvidence(source);
        Assert.NotNull(evidence);
        Assert.Equal(2, evidence.SignatureTimestamps.Count);
        Assert.Equal(new int?[] { 1, 0 }, evidence.TimestampValidationData.Select(group => group.TimestampIndex));

        source.Position = 0;
        var verified = XadesVerifier.VerifySignatureTimestamps(source);
        Assert.NotNull(verified);
        Assert.Equal(new[] { 0, 1 }, verified.Select(result => result.TimestampIndex));
        Assert.NotEqual(verified[0].TimestampId, verified[1].TimestampId);
        Assert.All(verified, result =>
        {
            Assert.Equal(0, result.TokenIndex);
            Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
            Assert.True(result.TokenSignatureValid);
        });

        foreach (var group in evidence.TimestampValidationData)
        {
            int index = group.TimestampIndex!.Value;
            var timestamp = evidence.SignatureTimestamps[index];
            Assert.NotNull(timestamp.Id);
            Assert.Equal("#" + timestamp.Id, group.DeclaredUri);
            Assert.Equal(timestamp.Id, verified[index].TimestampId);
            Assert.Equal(2, group.Material.Certificates.Count);
            Assert.Contains(group.Material.Certificates, value =>
                value.Span.SequenceEqual(verified[index].TokenSignerCertificate!.Value.Span));
            Assert.DoesNotContain(group.Material.Certificates, value =>
                value.Span.SequenceEqual(verified[1 - index].TokenSignerCertificate!.Value.Span));
            Assert.Equal(crl ? 1 : 0, group.Material.CertificateRevocationLists.Count);
            Assert.Equal(crl ? 0 : 1, group.Material.OcspResponses.Count);
        }

        var hashes = evidence.SignatureTimestamps.SelectMany(timestamp => timestamp.Tokens)
            .Select(token => token.EncodedToken)
            .Concat(Values(evidence.SignatureValidationData))
            .Concat(evidence.TimestampValidationData.SelectMany(group => Values(group.Material)))
            .Select(value => Convert.ToHexString(SHA256.HashData(value.Span)));
        Assert.Equal(File.ReadAllLines(Path.Combine(Fixtures, name + ".sha256")), hashes);

        source.Position = 0;
        using var signer = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, name + ".cer"));
        if (crl)
            Assert.NotNull(SameDocumentVerifier.VerifyXadesPayload(source, signer));
        else
            Assert.NotNull(XadesVerifier.VerifyDetached(source, signer, new Dictionary<string, ReadOnlyMemory<byte>>
            {
                ["detached-payload.bin"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
            }));
    }

    [Fact]
    public void ConflictingAdjacentHintDefersToPositionAndExternalHintRemainsUnresolved()
    {
        var document = ReadFixture();
        var timestamps = document.GetElementsByTagName("SignatureTimeStamp", Xades);
        var groups = document.GetElementsByTagName("TimeStampValidationData", Xades141);
        var groupForSecond = (XmlElement)groups[0]!;
        var groupForFirst = (XmlElement)groups[1]!;
        Assert.Equal("#" + ((XmlElement)timestamps[1]!).GetAttribute("Id"), groupForSecond.GetAttribute("URI"));

        const string external = "https://example.invalid/evidence#timestamp";
        groupForFirst.SetAttribute("URI", external);
        groupForSecond.ParentNode!.InsertAfter(groupForSecond, timestamps[0]!);
        var read = Read(document);
        Assert.NotNull(read);
        Assert.Equal(new int?[] { 0, null }, read.TimestampValidationData.Select(group => group.TimestampIndex));
        Assert.Equal(external, read.TimestampValidationData[1].DeclaredUri);
    }

    [Fact]
    public void RejectsDuplicateTimestampIdsAndDoesNotResolveNonTimestampFragments()
    {
        var document = ReadFixture();
        var timestamps = document.GetElementsByTagName("SignatureTimeStamp", Xades);
        var groups = document.GetElementsByTagName("TimeStampValidationData", Xades141);
        var group = (XmlElement)groups[0]!;
        group.SetAttribute("URI", "#" + ((XmlElement)groups[1]!).GetAttribute("Id"));
        var read = Read(document);
        Assert.NotNull(read);
        Assert.Null(read.TimestampValidationData[0].TimestampIndex);
        Assert.Equal(0, read.TimestampValidationData[1].TimestampIndex);

        ((XmlElement)timestamps[1]!).SetAttribute("Id", ((XmlElement)timestamps[0]!).GetAttribute("Id"));
        Assert.Null(Read(document));
    }

    private static XmlDocument ReadFixture()
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, "xades-lt-multiple-crl.xml"));
        return document;
    }

    private static XadesLongTermEvidence? Read(XmlDocument document)
    {
        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        return XadesEvidenceReader.ReadLongTermEvidence(source);
    }

    private static IEnumerable<ReadOnlyMemory<byte>> Values(XadesValidationMaterial material) =>
        material.Certificates.Concat(material.CertificateRevocationLists).Concat(material.OcspResponses);
}
