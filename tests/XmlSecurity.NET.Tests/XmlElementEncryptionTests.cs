using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET.Tests;

public class XmlElementEncryptionTests
{
    [Fact]
    public void StandaloneRoundTripAndWrongKeyDoNotReleasePlaintext()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] xml = "<x:Node xmlns:x='urn:test'>value</x:Node>"u8.ToArray();
        using var encrypted = new MemoryStream();
        XmlElementEncryption.Encrypt(new MemoryStream(xml), encrypted, key);
        using var decoded = new MemoryStream();
        XmlElementEncryption.Decrypt(new MemoryStream(encrypted.ToArray()), decoded, key);
        Assert.Equal(xml, decoded.ToArray());

        using var rejected = new MemoryStream();
        key[0] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() =>
            XmlElementEncryption.Decrypt(new MemoryStream(encrypted.ToArray()), rejected, key));
        Assert.Empty(rejected.ToArray());
    }

    [Fact]
    public void NamedRecipientsShareOneCiphertextAndAmbiguousSelectionReleasesNothing()
    {
        using var first = RSA.Create(2048);
        using var second = RSA.Create(2048);
        byte[] xml = "<r>payload</r>"u8.ToArray();
        using var encrypted = new MemoryStream();
        XmlElementEncryption.EncryptForRecipients(new MemoryStream(xml), encrypted,
            new Dictionary<string, RSA> { ["First"] = first, ["Second"] = second });
        byte[] ciphertext = encrypted.ToArray();
        using var output = new MemoryStream();
        XmlElementEncryption.Decrypt(new MemoryStream(ciphertext), output, second, "Second");
        Assert.Equal(xml, output.ToArray());

        using var rejected = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            XmlElementEncryption.Decrypt(new MemoryStream(ciphertext), rejected, second, "second"));
        Assert.Throws<CryptographicException>(() =>
            XmlElementEncryption.Decrypt(new MemoryStream(ciphertext), rejected, first, "Second"));
        string duplicate = Encoding.UTF8.GetString(ciphertext).Replace("Recipient=\"First\"", "Recipient=\"Second\"");
        Assert.Throws<CryptographicException>(() =>
            XmlElementEncryption.Decrypt(new MemoryStream(Encoding.UTF8.GetBytes(duplicate)), rejected, second, "Second"));
        Assert.Empty(rejected.ToArray());
    }

    [Fact]
    public void StreamsLargeSiblingsAndMultipleBoundedChildrenWithoutSeeking()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        string big = new('x', 1_100_000);
        string xml = "<r xmlns:t='urn:test'><large>" + big +
            "</large><!-- keep --><t:Secret>first</t:Secret><t:Secret>second</t:Secret></r>";
        using var encrypted = new MemoryStream();
        var name = new XmlQualifiedName("Secret", "urn:test");
        using var input = new ForwardOnlyStream(Encoding.UTF8.GetBytes(xml));
        XmlElementEncryption.EncryptChildren(input, encrypted, name, key);
        using var recovered = new MemoryStream();
        using var ciphertext = new ForwardOnlyStream(encrypted.ToArray());
        XmlElementEncryption.DecryptChildren(ciphertext, recovered, key);

        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(Encoding.UTF8.GetString(recovered.ToArray()));
        Assert.Equal(big, document.GetElementsByTagName("large")[0]!.InnerText);
        Assert.Equal(new[] { "first", "second" },
            document.GetElementsByTagName("Secret", "urn:test").Cast<XmlElement>().Select(x => x.InnerText));
        Assert.Contains("<!-- keep -->", document.OuterXml);
    }

    [Fact]
    public void RejectsDtdAndOversizedEncryptedElement()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        using var output = new MemoryStream();
        Assert.Throws<XmlException>(() =>
            XmlElementEncryption.Encrypt(new MemoryStream("<!DOCTYPE r><r/>"u8.ToArray()), output, key));
        Assert.Throws<CryptographicException>(() =>
            XmlElementEncryption.Encrypt(new MemoryStream(new byte[1_000_001]), output, key));
        Assert.Empty(output.ToArray());
    }

    private sealed class ForwardOnlyStream(byte[] input) : MemoryStream(input, writable: false)
    {
        public override bool CanSeek => false;
        public override long Seek(long offset, SeekOrigin loc) => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }
    }
}
