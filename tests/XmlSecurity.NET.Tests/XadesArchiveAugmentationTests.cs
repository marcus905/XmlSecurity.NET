using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XadesArchiveAugmentationTests
{
    private const string Exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private const string Inclusive = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    private const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    private const string Xades141 = "http://uri.etsi.org/01903/v1.4.1#";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("xades-archive-crl", false)]
    [InlineData("xades-archive-ocsp", true)]
    public void MatchesDssArchiveImprintAndPreservesAllPriorEvidence(string name, bool detached)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        using var certificate = LoadCertificate(name);
        var attachments = detached ? Attachments() : null;
        var before = Assert.IsType<XadesLongTermEvidence>(XadesEvidenceReader.ReadLongTermEvidence(source));
        Assert.Null(before.ArchiveTimestamp);
        Assert.Equal(2, before.SignatureTimestamps.Count);

        source.Position = 0;
        var imprintInput = XadesAugmenter.GetArchiveTimestampInput(source, certificate, Exclusive, attachments);
        Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, name + ".imprint")), SHA512.HashData(imprintInput));
        byte[] token = ReadToken(name);
        var tsaMaterial = before.TimestampValidationData.Single(group => group.TimestampIndex == 0).Material;
        source.Position = 0;
        byte[] xml = XadesAugmenter.AugmentBaselineLT(source, certificate, new(Exclusive, token, tsaMaterial), attachments);
        Assert.True(source.CanRead);
        using var encoded = new MemoryStream(xml);
        var after = Assert.IsType<XadesLongTermEvidence>(XadesEvidenceReader.ReadLongTermEvidence(encoded));
        var archive = Assert.IsType<XadesArchiveTimestamp>(after.ArchiveTimestamp);
        Assert.Equal(token, Assert.Single(archive.Tokens).EncodedToken.ToArray());
        Assert.Equal(Exclusive, archive.CanonicalizationAlgorithm);
        Assert.Equal(Hashes(tsaMaterial), Hashes(archive.ValidationData!));
        encoded.Position = 0;
        var verified = Assert.Single(XadesVerifier.VerifyArchiveTimestamps(encoded, certificate, attachments)!);
        Assert.Equal(archive.Id, verified.TimestampId);
        Assert.Equal(XadesTimestampImprintStatus.Match, verified.ImprintStatus);
        Assert.True(verified.TokenSignatureValid);
        Assert.Equal(before.SignatureId, after.SignatureId);
        Assert.Equal(before.SignatureTimestamps.Select(timestamp => timestamp.Id), after.SignatureTimestamps.Select(timestamp => timestamp.Id));
        Assert.Equal(before.SignatureTimestamps.SelectMany(timestamp => timestamp.Tokens).Select(token => Hash(token.EncodedToken)),
            after.SignatureTimestamps.SelectMany(timestamp => timestamp.Tokens).Select(token => Hash(token.EncodedToken)));
        Assert.Equal(Hashes(before.SignatureValidationData), Hashes(after.SignatureValidationData));
        Assert.Equal(before.TimestampValidationData.Select(group => (group.TimestampIndex, group.DeclaredUri)),
            after.TimestampValidationData.Select(group => (group.TimestampIndex, group.DeclaredUri)));
        for (int i = 0; i < before.TimestampValidationData.Count; i++)
            Assert.Equal(Hashes(before.TimestampValidationData[i].Material), Hashes(after.TimestampValidationData[i].Material));

        encoded.Position = 0;
        Assert.All(XadesVerifier.VerifySignatureTimestamps(encoded)!, result =>
        {
            Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
            Assert.True(result.TokenSignatureValid);
        });
        encoded.Position = 0;
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineLT(encoded, certificate, new(Exclusive, token), attachments));
    }

    [Fact]
    public void RenewalRejectsAChangeToPreviouslyCoveredEvidence()
    {
        const string name = "xades-renew-crl";
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, name + ".xml"));
        var certificates = document.GetElementsByTagName("CertificateValues", Xades)[0]!;
        certificates.PrependChild(certificates.LastChild!);

        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        using var certificate = LoadCertificate(name);
        Assert.NotNull(SameDocumentVerifier.VerifyXadesPayload(source, certificate));
        source.Position = 0;
        var result = Assert.Single(XadesVerifier.VerifyArchiveTimestamps(source, certificate)!);
        Assert.Equal(XadesTimestampImprintStatus.Mismatch, result.ImprintStatus);
        Assert.True(result.TokenSignatureValid);
        source.Position = 0;
        var failure = Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.GetArchiveTimestampInput(source, certificate, Inclusive));
        Assert.Contains("earlier archive timestamp", failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void EarlierArchiveTsaEvidenceIsCoveredByRenewal()
    {
        const string name = "xades-renew-crl";
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, name + ".xml"));
        var archive = document.GetElementsByTagName("ArchiveTimeStamp", Xades141)[0]!;
        var archiveData = (XmlElement)archive.SelectSingleNode("following-sibling::*[1]")!;
        var certificates = archiveData.GetElementsByTagName("CertificateValues", Xades)[0]!;
        certificates.PrependChild(certificates.LastChild!);

        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        using var certificate = LoadCertificate(name);
        byte[] changed = XadesAugmenter.GetArchiveTimestampInput(source, certificate, Inclusive);
        Assert.False(SHA512.HashData(changed).AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(Fixtures, name + ".imprint"))));
        source.Position = 0;
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.RenewArchiveTimestamp(source, certificate, new(Inclusive, ReadToken(name))));
    }

    [Theory]
    [InlineData("xades-renew-crl", false)]
    [InlineData("xades-renew-ocsp", true)]
    public void RenewsWithDssImprintAndKeepsEarlierArchiveAndTsaEvidence(string name, bool detached)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        using var certificate = LoadCertificate(name);
        var attachments = detached ? Attachments() : null;
        var evidence = Assert.IsType<XadesLongTermEvidence>(XadesEvidenceReader.ReadLongTermEvidence(source));
        var original = Assert.Single(evidence.ArchiveTimestamps);
        Assert.Equal(Exclusive, original.CanonicalizationAlgorithm);
        Assert.NotNull(original.ValidationData);

        source.Position = 0;
        byte[] imprintInput = XadesAugmenter.GetArchiveTimestampInput(source, certificate, Inclusive, attachments);
        Assert.Equal(File.ReadAllBytes(Path.Combine(Fixtures, name + ".imprint")), SHA512.HashData(imprintInput));
        source.Position = 0;
        byte[] renewal = ReadToken(name);
        using var encoded = new MemoryStream(XadesAugmenter.RenewArchiveTimestamp(
            source, certificate, new(Inclusive, renewal), attachments));
        var renewed = Assert.IsType<XadesLongTermEvidence>(XadesEvidenceReader.ReadLongTermEvidence(encoded));
        Assert.Collection(renewed.ArchiveTimestamps, first =>
        {
            Assert.Equal(original.Id, first.Id);
            Assert.Equal(original.CanonicalizationAlgorithm, first.CanonicalizationAlgorithm);
            Assert.Equal(original.Tokens.Single().EncodedToken.ToArray(), first.Tokens.Single().EncodedToken.ToArray());
            Assert.Equal(Hashes(original.ValidationData), Hashes(first.ValidationData!));
        }, second =>
        {
            Assert.Equal(Inclusive, second.CanonicalizationAlgorithm);
            Assert.Equal(renewal, second.Tokens.Single().EncodedToken.ToArray());
        });
        Assert.Equal(Hashes(evidence.SignatureValidationData), Hashes(renewed.SignatureValidationData));
        Assert.Equal(evidence.SignatureTimestamps.SelectMany(timestamp => timestamp.Tokens).Select(token => Hash(token.EncodedToken)),
            renewed.SignatureTimestamps.SelectMany(timestamp => timestamp.Tokens).Select(token => Hash(token.EncodedToken)));

        encoded.Position = 0;
        var verified = XadesVerifier.VerifyArchiveTimestamps(encoded, certificate, attachments)!;
        Assert.Equal(new[] { 0, 1 }, verified.Select(result => result.TimestampIndex));
        Assert.Equal(renewed.ArchiveTimestamps.Select(timestamp => timestamp.Id), verified.Select(result => result.TimestampId));
        Assert.All(verified, result =>
        {
            Assert.Equal(0, result.TokenIndex);
            Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
            Assert.True(result.TokenSignatureValid);
        });
        Assert.True(encoded.CanRead);
    }

    [Fact]
    public void ReportsMatchingArchiveImprintWithInvalidTokenSignature()
    {
        const string name = "xades-renew-crl";
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, name + ".xml"));
        var archive = (XmlElement)document.GetElementsByTagName("ArchiveTimeStamp", Xades141)[0]!;
        var tokenElement = archive.GetElementsByTagName("EncapsulatedTimeStamp", Xades)[0]!;
        byte[] token = Convert.FromBase64String(tokenElement.InnerText);
        var cms = new SignedCms();
        cms.Decode(token);
        int signatureOffset = token.AsSpan().IndexOf(cms.SignerInfos[0].GetSignature());
        Assert.True(signatureOffset >= 0);
        token[signatureOffset] ^= 1;
        tokenElement.InnerText = Convert.ToBase64String(token);

        using var source = new MemoryStream(Encoding.UTF8.GetBytes(document.OuterXml));
        using var certificate = LoadCertificate(name);
        var result = Assert.Single(XadesVerifier.VerifyArchiveTimestamps(source, certificate)!);
        Assert.Equal(XadesTimestampImprintStatus.Match, result.ImprintStatus);
        Assert.False(result.TokenSignatureValid);
    }

    [Fact]
    public void RejectsAbsentArchiveOrUnauthenticatedDetachedContent()
    {
        const string name = "xades-renew-ocsp";
        using var certificate = LoadCertificate(name);
        using var detached = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        Assert.Null(XadesVerifier.VerifyArchiveTimestamps(detached, certificate));
        var attachments = Attachments();
        attachments["detached-payload.bin"] = new byte[] { 1 };
        detached.Position = 0;
        Assert.Null(XadesVerifier.VerifyArchiveTimestamps(detached, certificate, attachments));

        using var baselineLt = File.OpenRead(Path.Combine(Fixtures, "xades-archive-crl.xml"));
        using var baselineLtCertificate = LoadCertificate("xades-archive-crl");
        Assert.Null(XadesVerifier.VerifyArchiveTimestamps(baselineLt, baselineLtCertificate));
    }

    [Fact]
    public void RejectsArchiveTokenWhenAnExistingEvidenceValueMoves()
    {
        const string name = "xades-archive-crl";
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(Path.Combine(Fixtures, name + ".xml"));
        var certificates = document.GetElementsByTagName("CertificateValues", Xades)[0]!;
        certificates.PrependChild(certificates.LastChild!);

        byte[] changed = Encoding.UTF8.GetBytes(document.OuterXml);
        using var input = new MemoryStream(changed);
        using var certificate = LoadCertificate(name);
        Assert.NotNull(SameDocumentVerifier.VerifyXadesPayload(input, certificate));
        input.Position = 0;
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineLT(input, certificate, new(Exclusive, ReadToken(name))));
    }

    private static X509Certificate2 LoadCertificate(string name) =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, name + ".cer"));

    private static byte[] ReadToken(string name) => File.ReadAllBytes(Path.Combine(Fixtures, name + ".tst"));

    private static Dictionary<string, ReadOnlyMemory<byte>> Attachments() => new()
    {
        ["detached-payload.xml"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.xml")),
        ["detached-payload.bin"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
    };

    private static IEnumerable<string> Hashes(XadesValidationMaterial material) =>
        material.Certificates.Concat(material.CertificateRevocationLists).Concat(material.OcspResponses).Select(Hash);

    private static string Hash(ReadOnlyMemory<byte> value) => Convert.ToHexString(SHA256.HashData(value.Span));
}
