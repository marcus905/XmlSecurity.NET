using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class MixedSignatureTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string BinaryUri = "https://example.invalid/attachments/payload.bin";
    private const string NamespaceContext =
        " xmlns=\"urn:default\" xmlns:e=\"urn:xmlsecurity:envelope\" xmlns:p=\"urn:inclusive\"";
    private const string NamespaceChanges =
        "<e:Shadow xmlns:p=\"urn:shadow\">three</e:Shadow><e:Cleared xmlns=\"\">four</e:Cleared>";
    private const string XmlContext = " xml:base=\"outer/\" xml:id=\"container\" xml:lang=\"en\"";
    private static readonly string Fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    [Theory]
    [InlineData("mixed-santuario.xml")]
    [InlineData("mixed-santuario-inclusive.xml")]
    public void VerifiesSantuarioMixedSignatureAndMatchesCanonicalOctets(string fixture)
    {
        using var key = LoadPublicKey();
        var signature = LoadSantuarioSignature(fixture);
        var supplied = LoadContent();

        var results = DomXmlSignature.Verify(signature, key, supplied);

        Assert.Collection(Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(results),
            inclusive => AssertReference(inclusive, "#canonical",
                "<e:Item" + NamespaceContext + " Id=\"canonical\"" + XmlContext + ">one&#xD;two</e:Item>"),
            exclusive => AssertReference(exclusive, "#exclusive",
                "<e:Item" + NamespaceContext + " Id=\"exclusive\">" + NamespaceChanges + "</e:Item>"),
            detached =>
            {
                Assert.Equal(BinaryUri, detached.Uri);
                Assert.Equal(supplied[BinaryUri].ToArray(), detached.CanonicalOctets.ToArray());
            });
    }

    [Fact]
    public void RejectsMixedSignatureWhenEitherKindOfInputIsChanged()
    {
        using var key = LoadPublicKey();
        var signature = LoadSantuarioSignature();
        var supplied = LoadContent();
        var changed = new Dictionary<string, ReadOnlyMemory<byte>> { [BinaryUri] = new byte[] { 1 } };
        Assert.Null(DomXmlSignature.Verify(signature, key, changed));
        Assert.Null(DomXmlSignature.Verify(signature, key));

        var items = signature.OwnerDocument.GetElementsByTagName("Item", "urn:xmlsecurity:envelope");
        items[0]!.InnerText = "changed";
        Assert.Null(DomXmlSignature.Verify(signature, key, supplied));
    }

    [Fact]
    public void MixedSignerCoversSubtreeWholeDocumentAndDetachedBytes()
    {
        using var key = RSA.Create(2048);
        using var unsigned = File.OpenRead(Path.Combine(Fixtures, "mixed-unsigned.xml"));
        var supplied = LoadContent();

        byte[] signed = DomXmlSignature.SignMixed(unsigned, key, ["#canonical", "#envelope", ""],
            supplied, "#default p");

        Assert.True(unsigned.CanRead);
        using var input = new MemoryStream(signed);
        var signature = LoadSignature(input);
        var results = Assert.IsAssignableFrom<IReadOnlyList<VerifiedXmlReference>>(
            DomXmlSignature.Verify(signature, key, supplied));
        string envelope = "<e:Envelope" + NamespaceContext + " Id=\"envelope\"" + XmlContext +
            "><e:Item Id=\"canonical\">one&#xD;two</e:Item><e:Item Id=\"exclusive\">" + NamespaceChanges + "</e:Item></e:Envelope>";
        Assert.Collection(results,
            item => AssertReference(item, "#canonical",
                "<e:Item" + NamespaceContext + " Id=\"canonical\"" + XmlContext + ">one&#xD;two</e:Item>"),
            root => AssertReference(root, "#envelope", envelope),
            document => AssertReference(document, "", "<?mixed format=\"xml\"?>\n" + envelope),
            detached => Assert.Equal(supplied[BinaryUri].ToArray(), detached.CanonicalOctets.ToArray()));
    }

    private static Dictionary<string, ReadOnlyMemory<byte>> LoadContent() => new()
    {
        [BinaryUri] = File.ReadAllBytes(Path.Combine(Fixtures, "detached-payload.bin"))
    };

    private static RSA LoadPublicKey()
    {
        var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(Path.Combine(Fixtures, "mixed-santuario-key.pem")));
        return key;
    }

    private static XmlElement LoadSantuarioSignature(string fixture = "mixed-santuario.xml")
    {
        using var input = File.OpenRead(Path.Combine(Fixtures, fixture));
        return LoadSignature(input);
    }

    private static XmlElement LoadSignature(Stream input)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var reader = XmlReader.Create(input);
        document.Load(reader);
        return (XmlElement)document.GetElementsByTagName("Signature", Ds)[0]!;
    }

    private static void AssertReference(VerifiedXmlReference result, string uri, string expected)
    {
        Assert.Equal(uri, result.Uri);
        Assert.Equal(expected, Encoding.UTF8.GetString(result.CanonicalOctets.Span));
    }
}
