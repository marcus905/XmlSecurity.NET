using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XadesAugmenterTests
{
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("xades-augment-crl", false, 2)]
    [InlineData("xades-augment-ocsp", true, 3)]
    public void AddsCallerEvidenceAndPreservesEveryVerifiedReference(string name, bool detached, int referenceCount)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + "-bb.xml"));
        using var certificate = LoadCertificate(name);
        var (evidence, timestamp) = ReadDssEvidence(name);
        var attachments = detached ? Attachments() : null;
        using var rsa = certificate.GetRSAPublicKey()!;
        var before = VerifyReferences(source, rsa, attachments);
        Assert.Equal(referenceCount, before.Count);

        source.Position = 0;
        byte[] timestampInput = XadesAugmenter.GetSignatureTimestampInput(source, timestamp.CanonicalizationAlgorithm);
        Assert.Equal(evidence.SignatureTimestamps.Single().Tokens.Single().MessageImprint.ToArray(),
            SHA512.HashData(timestampInput));

        source.Position = 0;
        byte[] xml = XadesAugmenter.AugmentBaselineB(source, certificate, [timestamp],
            evidence.SignatureValidationData, attachments);
        Assert.True(source.CanRead);
        using var output = new MemoryStream(xml);
        var after = VerifyReferences(output, rsa, attachments);
        Assert.Equal(before.Select(reference => reference.Uri), after.Select(reference => reference.Uri));
        for (int i = 0; i < before.Count; i++)
            Assert.Equal(before[i].CanonicalOctets.ToArray(), after[i].CanonicalOctets.ToArray());

        output.Position = 0;
        var actual = XadesEvidenceReader.ReadLongTermEvidence(output);
        Assert.NotNull(actual);
        Assert.Equal(timestamp.EncodedToken.ToArray(), actual.SignatureTimestamps.Single().Tokens.Single().EncodedToken.ToArray());
        Assert.Equal(0, actual.TimestampValidationData.Single().TimestampIndex);
        Assert.Equal(Hashes(evidence.SignatureValidationData), Hashes(actual.SignatureValidationData));
        Assert.Equal(Hashes(timestamp.ValidationData!), Hashes(actual.TimestampValidationData.Single().Material));
    }

    [Fact]
    public void BaselineTRejectsUnknownTimestampIndexAndExistingValidationValues()
    {
        const string name = "xades-upgrade-crl";
        using var source = File.OpenRead(Path.Combine(Fixtures, name + "-bt.xml"));
        using var certificate = LoadCertificate(name);
        var evidence = ReadEvidence(name);
        var material = evidence.TimestampValidationData[0].Material;
        var invalidIndex = new Dictionary<int, XadesValidationMaterial> { [2] = material };
        Assert.Throws<ArgumentException>(() =>
            XadesAugmenter.AugmentBaselineT(source, certificate, invalidIndex, evidence.SignatureValidationData));

        using var alreadyAugmented = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineT(alreadyAugmented, certificate,
                new Dictionary<int, XadesValidationMaterial>(), evidence.SignatureValidationData));
    }

    [Theory]
    [InlineData("xades-upgrade-crl", false, 2)]
    [InlineData("xades-upgrade-ocsp", true, 3)]
    public void UpgradesDssBaselineTAndPreservesBothTimestampsAndAllReferences(string name, bool detached, int referenceCount)
    {
        using var source = File.OpenRead(Path.Combine(Fixtures, name + "-bt.xml"));
        using var certificate = LoadCertificate(name);
        using var key = certificate.GetRSAPublicKey()!;
        var attachments = detached ? Attachments() : null;
        var references = VerifyReferences(source, key, attachments);
        Assert.Equal(referenceCount, references.Count);
        source.Position = 0;
        var original = XadesVerifier.VerifySignatureTimestamps(source);
        Assert.NotNull(original);
        Assert.Equal(2, original.Count);
        var evidence = ReadEvidence(name);
        var groups = evidence.TimestampValidationData.ToDictionary(group => group.TimestampIndex!.Value, group => group.Material);

        source.Position = 0;
        using var output = new MemoryStream(XadesAugmenter.AugmentBaselineT(
            source, certificate, groups, evidence.SignatureValidationData, attachments));
        Assert.True(source.CanRead);
        var after = VerifyReferences(output, key, attachments);
        Assert.Equal(references.Select(reference => reference.Uri), after.Select(reference => reference.Uri));
        for (int i = 0; i < references.Count; i++)
            Assert.Equal(references[i].CanonicalOctets.ToArray(), after[i].CanonicalOctets.ToArray());

        output.Position = 0;
        var verification = XadesVerifier.VerifySignatureTimestamps(output);
        Assert.NotNull(verification);
        Assert.Equal(original.Count, verification.Count);
        for (int i = 0; i < original.Count; i++)
        {
            Assert.Equal(original[i].TimestampId, verification[i].TimestampId);
            Assert.Equal(original[i].Token.EncodedToken.ToArray(), verification[i].Token.EncodedToken.ToArray());
            Assert.Equal(XadesTimestampImprintStatus.Match, verification[i].ImprintStatus);
            Assert.True(verification[i].TokenSignatureValid);
        }

        output.Position = 0;
        var actual = XadesEvidenceReader.ReadLongTermEvidence(output);
        Assert.NotNull(actual);
        Assert.Equal(new int?[] { 0, 1 }, actual.TimestampValidationData.Select(group => group.TimestampIndex));
        Assert.Equal(Hashes(evidence.SignatureValidationData), Hashes(actual.SignatureValidationData));
        foreach (var group in actual.TimestampValidationData)
            Assert.Equal(Hashes(groups[group.TimestampIndex!.Value]), Hashes(group.Material));
    }

    [Fact]
    public void BaselineTRejectsAnExistingTimestampWithMismatchedImprint()
    {
        const string name = "xades-upgrade-crl";
        var input = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        input.Load(Path.Combine(Fixtures, name + "-bt.xml"));
        var value = input.GetElementsByTagName("SignatureValue", "http://www.w3.org/2000/09/xmldsig#")[0]!;
        value.InnerText = "\n" + value.InnerText;
        using var source = new MemoryStream(Encoding.UTF8.GetBytes(input.OuterXml));
        using var certificate = LoadCertificate(name);
        var evidence = ReadEvidence(name);
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineT(source, certificate, new Dictionary<int, XadesValidationMaterial>(),
                evidence.SignatureValidationData));
    }

    [Fact]
    public void AddsMultipleDssTimestampsWithTheirOwnValidationMaterial()
    {
        const string name = "xades-lt-multiple-crl";
        const string xades = "http://uri.etsi.org/01903/v1.3.2#";
        string path = Path.Combine(Fixtures, name + ".xml");
        using var source = File.OpenRead(path);
        using var certificate = LoadCertificate(name);
        var evidence = XadesEvidenceReader.ReadLongTermEvidence(source);
        Assert.NotNull(evidence);
        var timestamps = evidence.SignatureTimestamps.Select((timestamp, index) => new XadesTimestampAugmentation(
            timestamp.CanonicalizationAlgorithm!, timestamp.Tokens.Single().EncodedToken,
            evidence.TimestampValidationData.Single(group => group.TimestampIndex == index).Material)).ToArray();

        var precursor = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        precursor.Load(path);
        var unsigned = precursor.GetElementsByTagName("UnsignedProperties", xades)[0]!;
        unsigned.ParentNode!.RemoveChild(unsigned);
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(precursor.OuterXml));
        using var output = new MemoryStream(XadesAugmenter.AugmentBaselineB(input, certificate, timestamps, evidence.SignatureValidationData));
        var result = XadesEvidenceReader.ReadLongTermEvidence(output);
        Assert.NotNull(result);
        Assert.Equal(new int?[] { 0, 1 }, result.TimestampValidationData.Select(group => group.TimestampIndex));
        for (int i = 0; i < timestamps.Length; i++)
            Assert.Equal(Hashes(timestamps[i].ValidationData!), Hashes(result.TimestampValidationData[i].Material));
    }

    [Fact]
    public void RejectsWrongImprintAndAlreadyAugmentedInputs()
    {
        const string name = "xades-augment-crl";
        using var source = File.OpenRead(Path.Combine(Fixtures, name + "-bb.xml"));
        using var certificate = LoadCertificate(name);
        var (evidence, timestamp) = ReadDssEvidence(name);
        var (_, otherTimestamp) = ReadDssEvidence("xades-augment-ocsp");
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineB(source, certificate, [otherTimestamp], evidence.SignatureValidationData));

        using var alreadyAugmented = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineB(alreadyAugmented, certificate, [timestamp], evidence.SignatureValidationData));
    }

    [Fact]
    public void RejectsInvalidRevocationMaterialAndTamperedDetachedContent()
    {
        const string name = "xades-augment-ocsp";
        using var source = File.OpenRead(Path.Combine(Fixtures, name + "-bb.xml"));
        using var certificate = LoadCertificate(name);
        var (evidence, timestamp) = ReadDssEvidence(name);
        var attachments = Attachments();
        var material = evidence.SignatureValidationData with { OcspResponses = [new byte[] { 0x30, 0x00 }] };
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineB(source, certificate, [timestamp], material, attachments));

        source.Position = 0;
        attachments["detached-payload.bin"] = new byte[] { 0 };
        Assert.Throws<CryptographicException>(() =>
            XadesAugmenter.AugmentBaselineB(source, certificate, [timestamp], evidence.SignatureValidationData, attachments));
    }

    private static X509Certificate2 LoadCertificate(string name) =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Fixtures, name + ".cer"));

    private static (XadesLongTermEvidence Evidence, XadesTimestampAugmentation Timestamp) ReadDssEvidence(string name)
    {
        var evidence = ReadEvidence(name);
        var timestamp = Assert.Single(evidence.SignatureTimestamps);
        return (evidence, new(timestamp.CanonicalizationAlgorithm!, Assert.Single(timestamp.Tokens).EncodedToken,
            Assert.Single(evidence.TimestampValidationData).Material));
    }

    private static XadesLongTermEvidence ReadEvidence(string name)
    {
        using var input = File.OpenRead(Path.Combine(Fixtures, name + ".xml"));
        return Assert.IsType<XadesLongTermEvidence>(XadesEvidenceReader.ReadLongTermEvidence(input));
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> Attachments() => new()
    {
        ["detached-payload.xml"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.xml")),
        ["detached-payload.bin"] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
    };

    private static IReadOnlyList<VerifiedXmlReference> VerifyReferences(Stream input, RSA key,
        Dictionary<string, ReadOnlyMemory<byte>>? attachments)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(input);
        var signature = (XmlElement)document.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!;
        var verified = attachments is null ? DomXmlSignature.Verify(signature, key)
            : DomXmlSignature.Verify(signature, key, attachments);
        return Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(verified);
    }

    private static IEnumerable<string> Hashes(XadesValidationMaterial material) =>
        material.Certificates.Concat(material.CertificateRevocationLists).Concat(material.OcspResponses)
            .Select(value => Convert.ToHexString(SHA256.HashData(value.Span)));
}
