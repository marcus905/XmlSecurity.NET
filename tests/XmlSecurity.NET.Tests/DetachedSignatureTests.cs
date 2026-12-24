using System.Security.Cryptography;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class DetachedSignatureTests
{
    private const string XmlUri = "attachments/payload.xml";
    private const string BinaryUri = "https://example.invalid/attachments/payload.bin";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Fact]
    public void VerifiesBothSantuarioReferencesAndReturnsTheirExactOctets()
    {
        using var key = LoadPublicKey();
        var signature = LoadSantuarioSignature();
        var supplied = LoadContent();

        var results = DomXmlSignature.Verify(signature, key, supplied);

        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(results),
            xml => AssertReference(xml, XmlUri, supplied[XmlUri]),
            binary => AssertReference(binary, BinaryUri, supplied[BinaryUri]));
    }

    [Theory]
    [InlineData(XmlUri)]
    [InlineData(BinaryUri)]
    public void RejectsMissingOrTamperedContentInAnyReference(string uri)
    {
        using var key = LoadPublicKey();
        var signature = LoadSantuarioSignature();
        var supplied = LoadContent();

        supplied.Remove(uri);
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));

        byte[] changed = LoadContent()[uri].ToArray();
        changed[0] ^= 1;
        supplied.Add(uri, changed);
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Fact]
    public void DetachedReferencesRequireAnExplicitExactUriMatch()
    {
        using var key = LoadPublicKey();
        var signature = LoadSantuarioSignature();
        var supplied = LoadContent();
        var aliases = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.OrdinalIgnoreCase)
        {
            ["Attachments/Payload.xml"] = supplied[XmlUri],
            [BinaryUri] = supplied[BinaryUri]
        };

        Assert.True(aliases.ContainsKey(XmlUri));
        Assert.Null(DomXmlSignature.Verify(signature, key, aliases));
        Assert.Null(DomXmlSignature.Verify(signature, key));
    }

    [Fact]
    public void SignsSeveralReferencesIncludingEmptyContent()
    {
        using var key = RSA.Create(2048);
        var supplied = LoadContent();
        const string emptyUri = "attachments/empty.bin";
        supplied.Add(emptyUri, ReadOnlyMemory<byte>.Empty);

        byte[] signed = DomXmlSignature.SignDetached(key, supplied);
        using var input = new MemoryStream(signed);
        var results = DomXmlSignature.Verify(LoadSignature(input), key, supplied);

        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(results),
            binary => AssertReference(binary, BinaryUri, supplied[BinaryUri]),
            xml => AssertReference(xml, XmlUri, supplied[XmlUri]),
            empty => AssertReference(empty, emptyUri, supplied[emptyUri]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("#local")]
    [InlineData("attachments/payload.xml#local")]
    public void DetachedSignerRejectsSameDocumentAndFragmentUris(string uri)
    {
        using var key = RSA.Create(2048);
        var supplied = new Dictionary<string, ReadOnlyMemory<byte>> { [uri] = new byte[] { 1 } };

        Assert.Throws<CryptographicException>(() => DomXmlSignature.SignDetached(key, supplied));
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> LoadContent() => new()
    {
        [BinaryUri] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin")),
        [XmlUri] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.xml"))
    };

    private static RSA LoadPublicKey()
    {
        var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "detached-santuario-key.pem")));
        return key;
    }

    private static XmlElement LoadSantuarioSignature()
    {
        using var input = File.OpenRead(Path.Combine(Fixtures, "detached-santuario.xml"));
        return LoadSignature(input);
    }

    private static XmlElement LoadSignature(Stream input)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var reader = XmlReader.Create(input);
        document.Load(reader);
        return document.DocumentElement!;
    }

    private static void AssertReference(VerifiedXmlReference result, string uri, ReadOnlyMemory<byte> expected)
    {
        Assert.Equal(uri, result.Uri);
        Assert.Equal(expected.ToArray(), result.DigestInput.ToArray());
        Assert.Equal(result.CanonicalOctets, result.DigestInput);
    }

    [Fact]
    public void DigestInputSharesTheExistingRecordPropertyStorage()
    {
        ReadOnlyMemory<byte> original = new byte[] { 1 };
        var result = new VerifiedXmlReference(Uri: "attachment.bin", CanonicalOctets: original);
        var (uri, canonicalOctets) = result;
        Assert.Equal("attachment.bin", uri);
        Assert.Equal(original, canonicalOctets);
        Assert.Equal(original, result.DigestInput);

        ReadOnlyMemory<byte> replacement = new byte[] { 2, 3 };
        var updated = result with { CanonicalOctets = replacement };
        Assert.Equal(replacement, updated.DigestInput);
        Assert.Equal(original, result.DigestInput);
    }
}
