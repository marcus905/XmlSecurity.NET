using System.Security.Cryptography;
using System.Text;
using System.Xml;
using static XmlSecurity.NET.XmlSignatureAlgorithms;

namespace XmlSecurity.NET.Tests;

public class SignatureAlgorithmTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Attachment = "attachments/algorithms.bin";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
    private static readonly string Algorithms = Path.Combine(Fixtures, "algorithms");

    [Theory]
    [InlineData("rsa-sha256", "rsa", RsaSha256)]
    [InlineData("rsa-sha384", "rsa", RsaSha384)]
    [InlineData("rsa-sha512", "rsa", RsaSha512)]
    [InlineData("rsa-pss-sha256", "rsa", RsaPssSha256)]
    [InlineData("rsa-pss-sha384", "rsa", RsaPssSha384)]
    [InlineData("rsa-pss-sha512", "rsa", RsaPssSha512)]
    [InlineData("ecdsa-sha256", "secp256r1", EcdsaSha256)]
    [InlineData("ecdsa-sha384", "secp384r1", EcdsaSha384)]
    [InlineData("ecdsa-sha512", "secp521r1", EcdsaSha512)]
    public void VerifiesSantuarioSignatureUsingPerCallResolverAndAllDigestMethods(
        string fixture, string keyName, string method)
    {
        using var key = LoadPublicKey(keyName);
        var signature = ReadSignature(fixture);
        var attachment = ReadAttachment();
        int calls = 0;

        var result = DomXmlSignature.VerifyWithKeyResolver(signature, request =>
        {
            calls++;
            Assert.Equal(method, request.SignatureAlgorithm);
            return ReadKeyName(request.KeyInfo) == keyName ? key : null;
        }, attachment);

        Assert.Equal(1, calls);
        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(result),
            document => AssertReference(document, "", Encoding.UTF8.GetBytes(
                "<a:Envelope xmlns:a=\"urn:xmlsecurity:algorithms\"><a:Payload Id=\"payload\">algorithm oracle</a:Payload></a:Envelope>")),
            payload => AssertReference(payload, "#payload", Encoding.UTF8.GetBytes(
                "<a:Payload xmlns:a=\"urn:xmlsecurity:algorithms\" Id=\"payload\">algorithm oracle</a:Payload>")),
            detached => AssertReference(detached, Attachment, attachment[Attachment].ToArray()));
        Assert.Equal(3, DomXmlSignature.Verify(signature, key, attachment)?.Count);
    }

    [Fact]
    public void KeyInfoIsIsolatedAndEachOperationRequiresAnAuthorizedKey()
    {
        using var key = LoadPublicKey("rsa");
        using var wrong = RSA.Create(2048);
        var signature = ReadSignature("rsa-pss-sha384");
        var attachment = ReadAttachment();

        Assert.Equal(3, DomXmlSignature.VerifyWithKeyResolver(signature, request =>
        {
            Assert.Equal("rsa", ReadKeyName(request.KeyInfo));
            request.KeyInfo!.RemoveAll();
            return key;
        }, attachment)?.Count);

        var keyInfo = (XmlElement)signature.GetElementsByTagName("KeyInfo", Ds)[0]!;
        Assert.Equal("rsa", ReadKeyName(keyInfo));
        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature, _ => null, attachment));
        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature, _ => wrong, attachment));

        keyInfo.GetElementsByTagName("KeyName", Ds)[0]!.InnerText = "another-key";
        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature,
            request => ReadKeyName(request.KeyInfo) == "rsa" ? key : null, attachment));
    }

    [Fact]
    public void RejectsWrongKeyTypeAndChangedSha512Attachment()
    {
        using var ec = LoadPublicKey("secp521r1");
        using var rsa = LoadPublicKey("rsa");
        var signature = ReadSignature("ecdsa-sha512");
        var attachment = ReadAttachment();

        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature, _ => rsa, attachment));
        attachment[Attachment] = new byte[] { 1 };
        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature, _ => ec, attachment));
    }

    [Fact]
    public void UnsupportedSignatureMethodDoesNotInvokeResolver()
    {
        var signature = ReadSignature("rsa-sha256");
        var method = (XmlElement)signature.GetElementsByTagName("SignatureMethod", Ds)[0]!;
        method.SetAttribute("Algorithm", Ds + "rsa-sha1");

        Assert.Null(DomXmlSignature.VerifyWithKeyResolver(signature,
            _ => throw new InvalidOperationException("Unsupported methods must be rejected before key selection"),
            ReadAttachment()));
    }

    [Fact]
    public void SignsEcdsaWithKeyNameAndIndependentReferenceDigest()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var unsigned = File.OpenRead(Path.Combine(Fixtures, "algorithms-unsigned.xml"));
        string label = "example-p384";
        byte[] xml = DomXmlSignature.SignReferences(unsigned, key,
            [new("#payload") { DigestAlgorithm = Sha512 }], detachedContent: null, new(EcdsaSha384, label));

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var stream = new MemoryStream(xml);
        document.Load(stream);
        var signature = (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
        var digest = (XmlElement)document.GetElementsByTagName("DigestMethod", Ds)[0]!;
        Assert.Equal(Sha512, digest.GetAttribute("Algorithm"));
        var result = DomXmlSignature.VerifyWithKeyResolver(signature, request =>
            request.SignatureAlgorithm == EcdsaSha384 && ReadKeyName(request.KeyInfo) == label ? key : null);
        Assert.Single(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(result));
    }

    private static XmlElement ReadSignature(string fixture)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var reader = XmlReader.Create(Path.Combine(Algorithms, fixture + ".xml"));
        document.Load(reader);
        return (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
    }

    private static AsymmetricAlgorithm LoadPublicKey(string keyName)
    {
        AsymmetricAlgorithm key = keyName == "rsa" ? RSA.Create() : ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Algorithms, keyName + ".pem")));
        return key;
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> ReadAttachment() => new()
    {
        [Attachment] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
    };

    private static string? ReadKeyName(XmlElement? keyInfo) => keyInfo?.GetElementsByTagName("KeyName", Ds)[0]?.InnerText;

    private static void AssertReference(VerifiedXmlReference result, string uri, byte[] octets)
    {
        Assert.Equal(uri, result.Uri);
        Assert.Equal(octets, result.CanonicalOctets.ToArray());
    }
}
