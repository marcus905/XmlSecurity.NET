using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace XmlSecurity.NET;

/// <summary>XML Encryption 1.1 AES-256-GCM with a caller-provided content key.</summary>
public static class XmlElementEncryption
{
    private const string Enc = "http://www.w3.org/2001/04/xmlenc#";
    private const string Algorithm = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    private const string Enc11 = "http://www.w3.org/2009/xmlenc11#";
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Oaep = Enc11 + "rsa-oaep";
    private const string Mgf = Enc11 + "mgf1sha256";
    private const string Xmlns = "http://www.w3.org/2000/xmlns/";
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MaxElementBytes = 1_000_000;
    private const int MaxCipherBytes = MaxElementBytes + NonceLength + TagLength;
    private const int MaxRecipients = 16;
    private const int MaxRecipientNameLength = 256;
    private const int MaxWrappedKeyBytes = 2048;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private sealed record WrappedKey(string? Recipient, byte[] Ciphertext);

    /// <summary>Encrypts a UTF-8 XML element document as standalone EncryptedData.</summary>
    public static void Encrypt(Stream input, Stream output, ReadOnlySpan<byte> key) =>
        EncryptCore(input, output, key, content: false, wrapped: null);

    /// <summary>Encrypts UTF-8 element content as standalone EncryptedData of Type Content.</summary>
    public static void EncryptContent(Stream input, Stream output, ReadOnlySpan<byte> key) =>
        EncryptCore(input, output, key, content: true, wrapped: null);

    /// <summary>Encrypts an element using a fresh AES key wrapped for the RSA recipient.</summary>
    public static void Encrypt(Stream input, Stream output, RSA recipient) =>
        EncryptForRecipient(input, output, recipient, content: false);

    /// <summary>Encrypts element content using a fresh AES key wrapped for the RSA recipient.</summary>
    public static void EncryptContent(Stream input, Stream output, RSA recipient) =>
        EncryptForRecipient(input, output, recipient, content: true);

    /// <summary>Encrypts one element for up to 16 distinctly named RSA recipients.</summary>
    public static void EncryptForRecipients(Stream input, Stream output, IReadOnlyDictionary<string, RSA> recipients) =>
        EncryptForRecipients(input, output, recipients, content: false);

    /// <summary>Encrypts one content fragment for up to 16 distinctly named RSA recipients.</summary>
    public static void EncryptContentForRecipients(Stream input, Stream output, IReadOnlyDictionary<string, RSA> recipients) =>
        EncryptForRecipients(input, output, recipients, content: true);

    private static void EncryptForRecipient(Stream input, Stream output, RSA recipient, bool content)
    {
        ValidateRecipient(recipient);
        EncryptForRecipients(input, output, [new KeyValuePair<string?, RSA>(null, recipient)], content);
    }

    private static void EncryptForRecipients(Stream input, Stream output, IReadOnlyDictionary<string, RSA> recipients, bool content)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (recipients.Count is < 1 or > MaxRecipients)
            throw new ArgumentException("Expected 1 to 16 recipients.", nameof(recipients));
        var entries = new List<KeyValuePair<string?, RSA>>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, recipient) in recipients)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            if (name.Length > MaxRecipientNameLength || !names.Add(name))
                throw new ArgumentException("Expected distinct recipient names of up to 256 characters.", nameof(recipients));
            XmlConvert.VerifyXmlChars(name);
            ValidateRecipient(recipient);
            if ((recipient.KeySize + 7) / 8 > MaxWrappedKeyBytes)
                throw new CryptographicException("The recipient RSA key exceeds the supported size.");
            entries.Add(new(name, recipient));
        }
        EncryptForRecipients(input, output, entries, content);
    }

    private static void EncryptForRecipients(Stream input, Stream output,
        IReadOnlyList<KeyValuePair<string?, RSA>> recipients, bool content)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var wrapped = new WrappedKey[recipients.Count];
            for (int i = 0; i < wrapped.Length; i++)
            {
                var (name, recipient) = recipients[i];
                wrapped[i] = new(name, recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA256));
            }
            EncryptCore(input, output, key, content, wrapped);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static void EncryptCore(Stream input, Stream output, ReadOnlySpan<byte> key, bool content, WrappedKey[]? wrapped)
    {
        ValidateArguments(input, output, key);
        using var buffer = new ElementBuffer();
        input.CopyTo(buffer, 8192);
        ReadOnlySpan<byte> plaintext = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
        try
        {
            ValidatePlaintext(plaintext, content);
            using var writer = CreateWriter(output);
            WriteEncrypted(writer, plaintext, key, content, wrapped);
        }
        finally { CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0, (int)buffer.Length)); }
    }

    /// <summary>Authenticates and recovers the original UTF-8 element octets.</summary>
    public static void Decrypt(Stream input, Stream output, ReadOnlySpan<byte> key) =>
        DecryptCore(input, output, key, content: false, recipient: null);

    /// <summary>Authenticates and recovers the original UTF-8 content fragment.</summary>
    public static void DecryptContent(Stream input, Stream output, ReadOnlySpan<byte> key) =>
        DecryptCore(input, output, key, content: true, recipient: null);

    /// <summary>Unwraps the content key and authenticates a standalone encrypted element.</summary>
    public static void Decrypt(Stream input, Stream output, RSA recipient)
    {
        ValidateRecipient(recipient);
        DecryptCore(input, output, default, content: false, recipient);
    }

    /// <summary>Unwraps the content key and authenticates a standalone encrypted content fragment.</summary>
    public static void DecryptContent(Stream input, Stream output, RSA recipient)
    {
        ValidateRecipient(recipient);
        DecryptCore(input, output, default, content: true, recipient);
    }

    /// <summary>Recovers an encrypted element using the caller's key and exact recipient label.</summary>
    public static void Decrypt(Stream input, Stream output, RSA recipient, string recipientName) =>
        DecryptForRecipient(input, output, recipient, recipientName, content: false);

    /// <summary>Recovers encrypted content using the caller's key and exact recipient label.</summary>
    public static void DecryptContent(Stream input, Stream output, RSA recipient, string recipientName) =>
        DecryptForRecipient(input, output, recipient, recipientName, content: true);

    private static void DecryptForRecipient(Stream input, Stream output, RSA recipient, string recipientName, bool content)
    {
        ValidateRecipient(recipient);
        ArgumentException.ThrowIfNullOrWhiteSpace(recipientName);
        if (recipientName.Length > MaxRecipientNameLength)
            throw new ArgumentException("Expected a recipient name of up to 256 characters.", nameof(recipientName));
        DecryptCore(input, output, default, content, recipient, recipientName);
    }

    private static void DecryptCore(Stream input, Stream output, ReadOnlySpan<byte> key, bool content, RSA? recipient,
        string? recipientName = null)
    {
        ValidateArguments(input, output, key, validateKey: recipient is null);
        using var reader = CreateReader(input, 2_000_000);
        reader.MoveToContent();
        byte[] plaintext = ReadEncrypted(reader, key, content, recipient, recipientName);
        try
        {
            if (reader.MoveToContent() != XmlNodeType.None)
                throw new XmlException("Expected a single EncryptedData document.");
            output.Write(plaintext);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    /// <summary>Streams a document and encrypts direct children of the root that match the supplied name.</summary>
    public static void EncryptChildren(Stream input, Stream output, XmlQualifiedName childName, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(childName);
        if (childName.IsEmpty || childName == new XmlQualifiedName("EncryptedData", Enc))
            throw new ArgumentException("Expected a plaintext child name.", nameof(childName));
        RewriteChildren(input, output, childName, key);
    }

    /// <summary>Streams a document and decrypts direct EncryptedData children of the root.</summary>
    public static void DecryptChildren(Stream input, Stream output, ReadOnlySpan<byte> key) =>
        RewriteChildren(input, output, childName: null, key);

    private static void RewriteChildren(Stream input, Stream output, XmlQualifiedName? childName, ReadOnlySpan<byte> key)
    {
        ValidateArguments(input, output, key);
        using var reader = CreateReader(input, 64_000_000);
        using var writer = CreateWriter(output);
        reader.Read();
        while (!reader.EOF && reader.NodeType != XmlNodeType.Element)
            CopyCurrent(reader, writer);
        if (reader.EOF)
            throw new XmlException("Expected a document element.");

        bool empty = reader.IsEmptyElement;
        CopyStart(reader, writer);
        reader.Read();
        if (!empty)
        {
            while (reader.NodeType != XmlNodeType.EndElement && !reader.EOF)
            {
                if (reader.NodeType == XmlNodeType.Element && childName is not null &&
                    reader.LocalName == childName.Name && reader.NamespaceURI == childName.Namespace)
                {
                    using var buffer = new ElementBuffer();
                    using (var elementWriter = CreateWriter(buffer))
                        CopyStandaloneElement(reader, elementWriter);
                    Span<byte> plaintext = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
                    try
                    {
                        ValidatePlaintext(plaintext);
                        WriteEncrypted(writer, plaintext, key);
                    }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                }
                else if (childName is null && reader.NodeType == XmlNodeType.Element &&
                    reader.LocalName == "EncryptedData" && reader.NamespaceURI == Enc)
                {
                    byte[] plaintext = ReadEncrypted(reader, key);
                    try
                    {
                        using var decoded = new MemoryStream(plaintext, writable: false);
                        using var elementReader = CreateReader(decoded, MaxElementBytes);
                        elementReader.MoveToContent();
                        writer.WriteNode(elementReader, defattr: false);
                    }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                }
                else
                {
                    CopyCurrent(reader, writer);
                }
            }

            reader.ReadEndElement();
        }
        writer.WriteEndElement();
        while (!reader.EOF)
            CopyCurrent(reader, writer);
    }

    private static void CopyStandaloneElement(XmlReader reader, XmlWriter writer)
    {
        var namespaces = ((IXmlNamespaceResolver)reader).GetNamespacesInScope(XmlNamespaceScope.ExcludeXml);
        bool empty = reader.IsEmptyElement;
        var declared = CopyStart(reader, writer);
        foreach (var (prefix, ns) in namespaces)
        {
            if (declared.Contains(prefix))
                continue;
            if (prefix.Length == 0)
                writer.WriteAttributeString("xmlns", ns);
            else
                writer.WriteAttributeString("xmlns", prefix, Xmlns, ns);
        }
        reader.Read();
        if (!empty)
        {
            while (reader.NodeType != XmlNodeType.EndElement && !reader.EOF)
                CopyCurrent(reader, writer);
            reader.ReadEndElement();
        }
        writer.WriteEndElement();
    }

    private static HashSet<string> CopyStart(XmlReader reader, XmlWriter writer)
    {
        writer.WriteStartElement(reader.Prefix, reader.LocalName, reader.NamespaceURI);
        var declared = new HashSet<string>(StringComparer.Ordinal);
        while (reader.MoveToNextAttribute())
        {
            if (reader.NamespaceURI == Xmlns)
                declared.Add(reader.Prefix.Length == 0 ? "" : reader.LocalName);
            writer.WriteAttributeString(reader.Prefix, reader.LocalName, reader.NamespaceURI, reader.Value);
        }
        reader.MoveToElement();
        return declared;
    }

    private static void CopyCurrent(XmlReader reader, XmlWriter writer)
    {
        if (reader.NodeType == XmlNodeType.XmlDeclaration)
            reader.Read();
        else
            writer.WriteNode(reader, defattr: false);
    }

    private static void WriteEncrypted(XmlWriter writer, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key,
        bool content = false, WrappedKey[]? wrapped = null)
    {
        var cipher = new byte[plaintext.Length + NonceLength + TagLength];
        RandomNumberGenerator.Fill(cipher.AsSpan(0, NonceLength));
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(cipher.AsSpan(0, NonceLength), plaintext, cipher.AsSpan(NonceLength, plaintext.Length),
            cipher.AsSpan(NonceLength + plaintext.Length, TagLength));
        writer.WriteStartElement("xenc", "EncryptedData", Enc);
        writer.WriteAttributeString("Type", Enc + (content ? "Content" : "Element"));
        writer.WriteStartElement("xenc", "EncryptionMethod", Enc);
        writer.WriteAttributeString("Algorithm", Algorithm);
        writer.WriteEndElement();
        if (wrapped is not null)
        {
            writer.WriteStartElement("ds", "KeyInfo", Ds);
            foreach (var item in wrapped)
                WriteWrappedKey(writer, item);
            writer.WriteEndElement();
        }
        WriteCipherData(writer, cipher);
        writer.WriteEndElement();
    }

    private static void WriteWrappedKey(XmlWriter writer, WrappedKey wrapped)
    {
        writer.WriteStartElement("xenc", "EncryptedKey", Enc);
        if (wrapped.Recipient is not null)
            writer.WriteAttributeString("Recipient", wrapped.Recipient);
        writer.WriteStartElement("xenc", "EncryptionMethod", Enc);
        writer.WriteAttributeString("Algorithm", Oaep);
        writer.WriteStartElement("ds", "DigestMethod", Ds);
        writer.WriteAttributeString("Algorithm", XmlSignatureAlgorithms.Sha256);
        writer.WriteEndElement();
        writer.WriteStartElement("xenc11", "MGF", Enc11);
        writer.WriteAttributeString("Algorithm", Mgf);
        writer.WriteEndElement();
        writer.WriteEndElement();
        WriteCipherData(writer, wrapped.Ciphertext);
        writer.WriteEndElement();
    }

    private static void WriteCipherData(XmlWriter writer, byte[] cipher)
    {
        writer.WriteStartElement("xenc", "CipherData", Enc);
        writer.WriteStartElement("xenc", "CipherValue", Enc);
        writer.WriteBase64(cipher, 0, cipher.Length);
        writer.WriteEndElement();
        writer.WriteEndElement();
    }
    private static byte[] ReadEncrypted(XmlReader reader, ReadOnlySpan<byte> key, bool content = false, RSA? recipient = null,
        string? recipientName = null)
    {
        if (!reader.IsStartElement("EncryptedData", Enc) || reader.GetAttribute("Type") != Enc + (content ? "Content" : "Element"))
            throw new CryptographicException("Unexpected EncryptedData type.");
        reader.ReadStartElement("EncryptedData", Enc);
        if (!reader.IsStartElement("EncryptionMethod", Enc) || reader.GetAttribute("Algorithm") != Algorithm)
            throw new CryptographicException("Expected AES-256-GCM.");
        bool empty = reader.IsEmptyElement;
        reader.ReadStartElement("EncryptionMethod", Enc);
        if (!empty)
            reader.ReadEndElement();
        byte[]? wrapped = recipient is null ? null : ReadWrappedKeys(reader, (recipient.KeySize + 7) / 8, recipientName);
        byte[] cipher = ReadCipherData(reader, MaxCipherBytes);
        reader.ReadEndElement();
        if (cipher.Length < NonceLength + TagLength)
            throw new CryptographicException("CipherValue is incomplete.");

        byte[]? unwrapped = null;
        byte[] plaintext = new byte[cipher.Length - NonceLength - TagLength];
        try
        {
            if (wrapped is not null)
            {
                unwrapped = recipient!.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
                if (unwrapped.Length != 32)
                    throw new CryptographicException("Invalid content key length.");
                key = unwrapped;
            }
            var data = cipher.AsSpan();
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(data[..NonceLength], data.Slice(NonceLength, plaintext.Length), data[^TagLength..], plaintext);
            ValidatePlaintext(plaintext, content);
            return plaintext;
        }
        catch (CryptographicException) when (wrapped is not null)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Unable to authenticate the encrypted data.");
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            if (unwrapped is not null)
                CryptographicOperations.ZeroMemory(unwrapped);
        }
    }

    private static byte[] ReadWrappedKeys(XmlReader reader, int keyBytes, string? recipientName)
    {
        ReadContainer(reader, "KeyInfo", Ds);
        byte[]? selected = null;
        if (recipientName is null)
        {
            selected = ReadWrappedKey(reader, keyBytes);
        }
        else
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            while (reader.IsStartElement("EncryptedKey", Enc))
            {
                string? name = reader.GetAttribute("Recipient");
                if (string.IsNullOrWhiteSpace(name) || name.Length > MaxRecipientNameLength ||
                    names.Count == MaxRecipients || !names.Add(name))
                    throw new CryptographicException("Expected distinct, bounded EncryptedKey recipient labels.");
                byte[] wrapped = ReadWrappedKey(reader, MaxWrappedKeyBytes);
                if (name == recipientName)
                    selected = wrapped;
            }
        }
        reader.ReadEndElement();
        if (selected is null || selected.Length != keyBytes)
            throw new CryptographicException("No matching wrapped key of the expected size.");
        return selected;
    }

    private static byte[] ReadWrappedKey(XmlReader reader, int limit)
    {
        ReadContainer(reader, "EncryptedKey", Enc);
        if (!reader.IsStartElement("EncryptionMethod", Enc) || reader.GetAttribute("Algorithm") != Oaep)
            throw new CryptographicException("Expected RSA-OAEP 1.1.");
        reader.ReadStartElement("EncryptionMethod", Enc);
        ReadAlgorithm(reader, "DigestMethod", Ds, XmlSignatureAlgorithms.Sha256);
        ReadAlgorithm(reader, "MGF", Enc11, Mgf);
        reader.ReadEndElement();
        byte[] wrapped = ReadCipherData(reader, limit);
        reader.ReadEndElement();
        return wrapped;
    }

    private static void ReadAlgorithm(XmlReader reader, string name, string ns, string algorithm)
    {
        if (!reader.IsStartElement(name, ns) || reader.GetAttribute("Algorithm") != algorithm)
            throw new CryptographicException("Unsupported RSA-OAEP parameters.");
        bool empty = reader.IsEmptyElement;
        reader.ReadStartElement(name, ns);
        if (!empty)
            reader.ReadEndElement();
    }

    private static void ReadContainer(XmlReader reader, string name, string ns)
    {
        if (!reader.IsStartElement(name, ns) || reader.IsEmptyElement)
            throw new CryptographicException($"Expected a non-empty {name} element.");
        reader.ReadStartElement(name, ns);
    }

    private static byte[] ReadCipherData(XmlReader reader, int limit)
    {
        ReadContainer(reader, "CipherData", Enc);
        if (!reader.IsStartElement("CipherValue", Enc))
            throw new CryptographicException("Expected an inline CipherValue.");
        using var buffer = new ElementBuffer(limit);
        var chunk = new byte[8192];
        int read;
        while ((read = reader.ReadElementContentAsBase64(chunk, 0, chunk.Length)) != 0)
            buffer.Write(chunk, 0, read);
        reader.ReadEndElement();
        return buffer.ToArray();
    }
    private static void ValidatePlaintext(ReadOnlySpan<byte> plaintext, bool content = false)
    {
        string xml = Utf8.GetString(plaintext);
        using var text = new StringReader(xml.Length > 0 && xml[0] == '\uFEFF' ? xml[1..] : xml);
        var settings = ReaderSettings(MaxElementBytes);
        if (content)
            settings.ConformanceLevel = ConformanceLevel.Fragment;
        using var reader = XmlReader.Create(text, settings);
        bool foundElement = false;
        while (reader.Read())
        {
            foundElement |= reader.NodeType == XmlNodeType.Element;
            if (content && reader.NodeType == XmlNodeType.XmlDeclaration)
                throw new XmlException("Content cannot contain an XML declaration.");
            if (reader.Depth >= 128)
                throw new XmlException("The encrypted element exceeds the XML depth limit.");
            if (reader.NodeType == XmlNodeType.XmlDeclaration &&
                reader.GetAttribute("encoding") is { } encoding && !encoding.Equals("utf-8", StringComparison.OrdinalIgnoreCase))
                throw new XmlException("Expected a UTF-8 element document.");
        }
        if (!content && !foundElement)
            throw new XmlException("Expected an XML element.");
    }

    private static void ValidateArguments(Stream input, Stream output, ReadOnlySpan<byte> key, bool validateKey = true)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Use separate input and output streams.", nameof(output));
        if (validateKey && key.Length != 32)
            throw new ArgumentException("Expected a 32-byte AES key.", nameof(key));
    }

    private static void ValidateRecipient(RSA recipient)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        if (recipient.KeySize < 2048)
            throw new CryptographicException("An RSA recipient key of at least 2048 bits is required.");
    }

    private static XmlWriter CreateWriter(Stream stream) => XmlWriter.Create(stream, new XmlWriterSettings
    {
        Encoding = Utf8, OmitXmlDeclaration = true, NewLineHandling = NewLineHandling.Entitize
    });

    private static XmlReader CreateReader(Stream stream, long maxCharacters) =>
        XmlReader.Create(stream, ReaderSettings(maxCharacters));

    private static XmlReaderSettings ReaderSettings(long maxCharacters) => new()
    {
        DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = maxCharacters
    };

    private sealed class ElementBuffer(int limit = MaxElementBytes) : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count)
        {
            CheckLength(count);
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            CheckLength(buffer.Length);
            base.Write(buffer);
        }

        public override void WriteByte(byte value)
        {
            CheckLength(1);
            base.WriteByte(value);
        }

        private void CheckLength(int count)
        {
            if (count > limit - Position)
                throw new CryptographicException("The XML Encryption element exceeds the byte limit.");
        }
    }
}
