using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using XmlSecurity.NET;
using static XmlSecurity.NET.XmlSignatureAlgorithms;

if (args is ["--detached", var fixtures, var detachedOutput])
{
    Directory.CreateDirectory(detachedOutput);
    using var detachedKey = RSA.Create(2048);
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        ["attachments/payload.xml"] = File.ReadAllBytes(Path.Combine(fixtures, "detached-payload.xml")),
        ["https://example.invalid/attachments/payload.bin"] = File.ReadAllBytes(Path.Combine(fixtures, "detached-payload.bin"))
    };
    File.WriteAllBytes(Path.Combine(detachedOutput, "managed-detached.xml"),
        DomXmlSignature.SignDetached(detachedKey, content));
    File.WriteAllText(Path.Combine(detachedOutput, "managed-detached-key.pem"), detachedKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--mixed", var mixedFixtures, var mixedOutput])
{
    Directory.CreateDirectory(mixedOutput);
    using var mixedKey = RSA.Create(2048);
    using var unsigned = File.OpenRead(Path.Combine(mixedFixtures, "mixed-unsigned.xml"));
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        ["https://example.invalid/attachments/payload.bin"] =
            File.ReadAllBytes(Path.Combine(mixedFixtures, "detached-payload.bin"))
    };
    File.WriteAllBytes(Path.Combine(mixedOutput, "managed-mixed.xml"),
        DomXmlSignature.SignMixed(unsigned, mixedKey, ["#canonical", "#envelope", ""], content, "#default p"));
    File.WriteAllText(Path.Combine(mixedOutput, "managed-mixed-key.pem"), mixedKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--transforms", var transformFixtures, var transformOutput])
{
    Directory.CreateDirectory(transformOutput);
    using var transformKey = RSA.Create(2048);
    using var unsigned = File.OpenRead(Path.Combine(transformFixtures, "transforms-unsigned.xml"));
    const string attachment = "attachments/payload.b64";
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        [attachment] = File.ReadAllBytes(Path.Combine(transformFixtures, "transforms-detached.b64"))
    };
    var namespaces = new Dictionary<string, string> { ["p"] = "urn:xmlsecurity:transforms" };
    byte[] transformed = DomXmlSignature.SignReferences(unsigned, transformKey,
    [
        new("#islands", new("ancestor-or-self::p:Keep", namespaces)),
        new("#chunks", new("self::text()[parent::p:Chunk]", namespaces), DecodeBase64: true),
        new("#whole", DecodeBase64: true),
        new(attachment, DecodeBase64: true)
    ], content);
    File.WriteAllBytes(Path.Combine(transformOutput, "managed-transforms.xml"), transformed);
    File.WriteAllText(Path.Combine(transformOutput, "managed-transforms-key.pem"), transformKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--chains", var chainFixtures, var chainOutput])
{
    Directory.CreateDirectory(chainOutput);
    using var chainKey = RSA.Create(2048);
    using var unsigned = File.OpenRead(Path.Combine(chainFixtures, "chains-unsigned.xml"));
    const string attachment = "attachments/double.b64";
    const string ds = "http://www.w3.org/2000/09/xmldsig#";
    const string xpath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        [attachment] = File.ReadAllBytes(Path.Combine(chainFixtures, "chains-detached.b64"))
    };
    var namespaces = new Dictionary<string, string> { ["p"] = "urn:xmlsecurity:transforms", ["ds"] = ds };
    var decode = new XmlSignatureTransform(ds + "base64");
    byte[] signedChains = DomXmlSignature.SignReferences(unsigned, chainKey,
    [
        new("") { Transforms =
        [
            new(ds + "enveloped-signature"),
            new(xpath, new("ancestor-or-self::p:Keep or ancestor-or-self::ds:Signature", namespaces))
        ] },
        new("#unfiltered") { Transforms = [] },
        new("#doubleencoded") { Transforms =
        [
            new(xpath, new("self::text()[parent::p:Chunk]", namespaces)),
            decode,
            decode
        ] },
        new(attachment) { Transforms = [decode, decode] }
    ], content);
    File.WriteAllBytes(Path.Combine(chainOutput, "managed-chains.xml"), signedChains);
    File.WriteAllText(Path.Combine(chainOutput, "managed-chains-key.pem"), chainKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--algorithms", var algorithmFixtures, var algorithmOutput])
{
    Directory.CreateDirectory(algorithmOutput);
    using var rsa = RSA.Create(2048);
    using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
    var cases = new (string Label, string Method, string KeyName, AsymmetricAlgorithm Key)[]
    {
        ("rsa-sha256", RsaSha256, "rsa", rsa),
        ("rsa-sha384", RsaSha384, "rsa", rsa),
        ("rsa-sha512", RsaSha512, "rsa", rsa),
        ("rsa-pss-sha256", RsaPssSha256, "rsa", rsa),
        ("rsa-pss-sha384", RsaPssSha384, "rsa", rsa),
        ("rsa-pss-sha512", RsaPssSha512, "rsa", rsa),
        ("ecdsa-sha256", EcdsaSha256, "secp256r1", p256),
        ("ecdsa-sha384", EcdsaSha384, "secp384r1", p384),
        ("ecdsa-sha512", EcdsaSha512, "secp521r1", p521)
    };
    const string attachment = "attachments/algorithms.bin";
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        [attachment] = File.ReadAllBytes(Path.Combine(algorithmFixtures, "detached-payload.bin"))
    };

    foreach (var (label, method, keyName, signingKey) in cases)
    {
        using var unsigned = File.OpenRead(Path.Combine(algorithmFixtures, "algorithms-unsigned.xml"));
        byte[] generated = DomXmlSignature.SignReferences(unsigned, signingKey,
        [
            new("") { DigestAlgorithm = Sha256 },
            new("#payload") { DigestAlgorithm = Sha384 },
            new(attachment) { DigestAlgorithm = Sha512 }
        ], content, new(method, keyName));
        File.WriteAllBytes(Path.Combine(algorithmOutput, label + ".xml"), generated);
        File.WriteAllText(Path.Combine(algorithmOutput, keyName + ".pem"), signingKey.ExportSubjectPublicKeyInfoPem());
    }
    return;
}

if (args is ["--transitions", var transitionFixtures, var transitionOutput])
{
    Directory.CreateDirectory(transitionOutput);
    using var transitionKey = RSA.Create(2048);
    using var unsigned = File.OpenRead(Path.Combine(transitionFixtures, "transitions-unsigned.xml"));
    const string attachment = "attachments/transition.xml";
    const string xpath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    const string exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    var content = new Dictionary<string, ReadOnlyMemory<byte>>
    {
        [attachment] = File.ReadAllBytes(Path.Combine(transitionFixtures, "transitions-content.xml"))
    };
    var select = new XmlSignatureTransform(xpath, new("ancestor-or-self::p:Keep",
        new Dictionary<string, string> { ["p"] = "urn:xmlsecurity:transition" }));
    var withComments = new XmlSignatureTransform(exclusive + "WithComments") { InclusivePrefixList = "#default q" };
    var withoutComments = new XmlSignatureTransform(exclusive) { InclusivePrefixList = "#default q" };
    byte[] generated = DomXmlSignature.SignReferences(unsigned, transitionKey,
    [
        new("#encoded") { Transforms = [new("http://www.w3.org/2000/09/xmldsig#base64"), select, withComments] },
        new(attachment) { Transforms = [select, withoutComments] },
        new("#native") { Transforms = [select, withComments] }
    ], content);
    File.WriteAllBytes(Path.Combine(transitionOutput, "managed-transitions.xml"), generated);
    File.WriteAllText(Path.Combine(transitionOutput, "managed-transitions-key.pem"), transitionKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is [var encryptionMode, var inputFile, var outputFile] &&
    encryptionMode is "--encrypt" or "--decrypt")
{
    // Public, synthetic interoperability key.
    byte[] encryptionKey = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
    using var encryptionInput = File.OpenRead(inputFile);
    using var encryptionOutput = File.Create(outputFile);
    if (encryptionMode == "--encrypt")
        XmlElementEncryption.Encrypt(encryptionInput, encryptionOutput, encryptionKey);
    else
        XmlElementEncryption.Decrypt(encryptionInput, encryptionOutput, encryptionKey);
    return;
}

if (args is ["--transport-keys", var transportDirectory])
{
    Directory.CreateDirectory(transportDirectory);
    using var recipient = RSA.Create(2048);
    File.WriteAllText(Path.Combine(transportDirectory, "recipient-public.pem"), recipient.ExportSubjectPublicKeyInfoPem());
    File.WriteAllText(Path.Combine(transportDirectory, "recipient-private.pem"), recipient.ExportPkcs8PrivateKeyPem());
    return;
}

if (args is ["--wrap-recipients", var wrappingType, var plaintext, var encrypted, var firstPublic, var secondPublic])
{
    using var first = RSA.Create();
    using var second = RSA.Create();
    first.ImportFromPem(File.ReadAllText(firstPublic));
    second.ImportFromPem(File.ReadAllText(secondPublic));
    using var source = File.OpenRead(plaintext);
    using var destination = File.Create(encrypted);
    var recipients = new Dictionary<string, RSA> { ["First"] = first, ["Second"] = second };
    if (wrappingType == "Content")
        XmlElementEncryption.EncryptContentForRecipients(source, destination, recipients);
    else
        XmlElementEncryption.EncryptForRecipients(source, destination, recipients);
    return;
}

if (args is ["--unwrap-recipient", var unwrappingType, var ciphertext, var recovered, var privateKey, var recipientName])
{
    using var recipient = RSA.Create();
    recipient.ImportFromPem(File.ReadAllText(privateKey));
    using var source = File.OpenRead(ciphertext);
    using var destination = File.Create(recovered);
    if (unwrappingType == "Content")
        XmlElementEncryption.DecryptContent(source, destination, recipient, recipientName);
    else
        XmlElementEncryption.Decrypt(source, destination, recipient, recipientName);
    return;
}

if (args is [var contentMode, var recipientFile, var contentInput, var contentOutput] &&
    contentMode is "--wrap-content" or "--unwrap-content")
{
    using var recipient = RSA.Create();
    recipient.ImportFromPem(File.ReadAllText(recipientFile));
    using var source = File.OpenRead(contentInput);
    using var destination = File.Create(contentOutput);
    if (contentMode == "--wrap-content")
        XmlElementEncryption.EncryptContent(source, destination, recipient);
    else
        XmlElementEncryption.DecryptContent(source, destination, recipient);
    return;
}

if (args is [var streamingMode, var streamingFixtures, var streamingDirectory] &&
    streamingMode is "--stream-sign" or "--stream-sign-base64")
{
    Directory.CreateDirectory(streamingDirectory);
    using var streamingKey = RSA.Create(2048);
    using var xmlInput = File.OpenRead(Path.Combine(streamingFixtures, "detached-payload.xml"));
    bool base64 = streamingMode == "--stream-sign-base64";
    using var binary = File.OpenRead(Path.Combine(streamingFixtures, base64 ? "detached-stream.b64" : "detached-payload.bin"));
    const string binaryUri = "https://example.invalid/attachments/payload.bin";
    byte[] signature = DomXmlSignature.SignDetachedStreams(streamingKey, new Dictionary<string, Stream>
    {
        ["attachments/payload.xml"] = xmlInput,
        [binaryUri] = binary
    }, base64 ? [binaryUri] : []);
    File.WriteAllBytes(Path.Combine(streamingDirectory, "managed-streamed.xml"), signature);
    File.WriteAllText(Path.Combine(streamingDirectory, "managed-streamed-key.pem"), streamingKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--sign-enveloped-stream", var unsignedEnvelopePath, var signedEnvelopePath, var envelopeKeyOut])
{
    using var streamKey = RSA.Create(2048);
    using var source = File.OpenRead(unsignedEnvelopePath);
    using var destination = File.Create(signedEnvelopePath);
    DomXmlSignature.SignEnvelopedStream(source, destination, streamKey);
    File.WriteAllText(envelopeKeyOut, streamKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--verify-enveloped-stream", var verifyEnvelopePath, var envelopeKeyIn, var envelopeCanonicalOut])
{
    using var streamKey = RSA.Create();
    streamKey.ImportFromPem(File.ReadAllText(envelopeKeyIn));
    using var source = File.OpenRead(verifyEnvelopePath);
    using var canonical = File.Create(envelopeCanonicalOut);
    if (!DomXmlSignature.VerifyEnvelopedStream(source, streamKey, canonical))
        throw new CryptographicException("Enveloped streaming verification failed.");
    return;
}

if (args is ["--sign-same-stream", var unsignedStreamPath, var signedStreamPath, var streamKeyOut, .. var signingIds])
{
    using var streamKey = RSA.Create(2048);
    using var source = File.OpenRead(unsignedStreamPath);
    using var destination = File.Create(signedStreamPath);
    if (signingIds.Length == 0)
        DomXmlSignature.SignSameDocumentStream(source, destination, streamKey, "payload");
    else
        DomXmlSignature.SignSameDocumentReferencesStream(source, destination, streamKey, signingIds);
    File.WriteAllText(streamKeyOut, streamKey.ExportSubjectPublicKeyInfoPem());
    return;
}

if (args is ["--verify-same-stream", var verifyStreamPath, var streamKeyIn, var streamCanonicalOut, .. var verifyingIds])
{
    using var streamKey = RSA.Create();
    streamKey.ImportFromPem(File.ReadAllText(streamKeyIn));
    using var source = File.OpenRead(verifyStreamPath);
    if (verifyingIds.Length == 0)
    {
        var reference = DomXmlSignature.VerifySameDocumentStream(source, streamKey, "payload")
            ?? throw new CryptographicException("Same-document streaming verification failed.");
        File.WriteAllBytes(streamCanonicalOut, reference.CanonicalOctets.ToArray());
    }
    else
    {
        var references = DomXmlSignature.VerifySameDocumentReferencesStream(source, streamKey, verifyingIds)
            ?? throw new CryptographicException("Same-document streaming verification failed.");
        foreach (var reference in references)
            File.WriteAllBytes($"{streamCanonicalOut}-{reference.Uri[1..]}.c14n", reference.CanonicalOctets.ToArray());
    }
    return;
}

if (args is [var augmentationMode, var augmentationDirectory] &&
    augmentationMode is "--augment-xades-lt" or "--upgrade-xades-lt" or "--archive-xades-lt" or "--renew-xades-archive")
{
    bool upgrade = augmentationMode == "--upgrade-xades-lt";
    bool renew = augmentationMode == "--renew-xades-archive";
    bool archive = renew || augmentationMode == "--archive-xades-lt";
    string prefix = renew ? "xades-renew" : archive ? "xades-archive" : upgrade ? "xades-upgrade" : "xades-augment";
    foreach (string suffix in new[] { "-crl", "-ocsp" })
    {
        string path = Path.Combine(augmentationDirectory, prefix + suffix);
        using var precursor = File.OpenRead(path + (archive ? ".xml" : upgrade ? "-bt.xml" : "-bb.xml"));
        using var evidenceSource = File.OpenRead(path + ".xml");
        using var signingCert = X509CertificateLoader.LoadCertificateFromFile(path + ".cer");
        var evidence = XadesEvidenceReader.ReadLongTermEvidence(evidenceSource)
            ?? throw new CryptographicException("The DSS fixture did not contain readable LT evidence.");
        var attachments = suffix == "-ocsp"
            ? new Dictionary<string, ReadOnlyMemory<byte>>
            {
                ["detached-payload.xml"] = File.ReadAllBytes(Path.Combine(augmentationDirectory, "detached-payload.xml")),
                ["detached-payload.bin"] = File.ReadAllBytes(Path.Combine(augmentationDirectory, "detached-payload.bin"))
            }
            : null;
        byte[] augmented;
        if (archive)
        {
            if (renew)
            {
                CheckArchives(precursor, 1);
                precursor.Position = 0;
            }
            string archiveCanonicalization = renew ? "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
                : "http://www.w3.org/2001/10/xml-exc-c14n#";
            var imprintInput = XadesAugmenter.GetArchiveTimestampInput(precursor, signingCert, archiveCanonicalization, attachments);
            if (!SHA512.HashData(imprintInput).AsSpan().SequenceEqual(File.ReadAllBytes(path + ".imprint")))
                throw new CryptographicException("The managed archive imprint differs from the DSS archive imprint.");
            precursor.Position = 0;
            var stamp = new XadesTimestampAugmentation(archiveCanonicalization, File.ReadAllBytes(path + ".tst"));
            augmented = renew ? XadesAugmenter.RenewArchiveTimestamp(precursor, signingCert, stamp, attachments)
                : XadesAugmenter.AugmentBaselineLT(precursor, signingCert, stamp, attachments);
            using var completed = new MemoryStream(augmented, writable: false);
            CheckArchives(completed, renew ? 2 : 1);
        }
        else if (upgrade)
        {
            var groups = evidence.TimestampValidationData.ToDictionary(group => group.TimestampIndex!.Value, group => group.Material);
            augmented = XadesAugmenter.AugmentBaselineT(precursor, signingCert, groups, evidence.SignatureValidationData, attachments);
        }
        else
        {
            var timestamp = evidence.SignatureTimestamps.Single();
            var augmentation = new XadesTimestampAugmentation(timestamp.CanonicalizationAlgorithm!,
                timestamp.Tokens.Single().EncodedToken, evidence.TimestampValidationData.Single().Material);
            augmented = XadesAugmenter.AugmentBaselineB(precursor, signingCert, [augmentation], evidence.SignatureValidationData, attachments);
        }
        File.WriteAllBytes(path + "-managed.xml", augmented);

        void CheckArchives(Stream input, int expected)
        {
            var results = XadesVerifier.VerifyArchiveTimestamps(input, signingCert, attachments);
            if (results?.Count != expected || results.Any(result =>
                result.ImprintStatus != XadesTimestampImprintStatus.Match || !result.TokenSignatureValid))
                throw new CryptographicException("Standalone verification did not confirm the expected archive timestamps.");
            Console.WriteLine($"Standalone verification confirmed {expected} archive timestamp(s) for {prefix}{suffix}.");
        }
    }
    return;
}

if (args is ["--xades-detached", var detachedFixtures, var outputDirectory])
{
    Directory.CreateDirectory(outputDirectory);
    using var signingKey = RSA.Create(2048);
    var detachedRequest = new CertificateRequest("CN=XmlSecurity.NET Detached Fixture", signingKey,
        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var now = DateTimeOffset.UtcNow;
    using var signingCertificate = detachedRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    var payloads = new Dictionary<string, XadesDetachedPayload>
    {
        ["detached-payload.xml"] = new(File.ReadAllBytes(Path.Combine(detachedFixtures, "detached-payload.xml")), "application/xml"),
        ["detached-payload.bin"] = new(File.ReadAllBytes(Path.Combine(detachedFixtures, "detached-payload.bin")))
    };
    File.WriteAllBytes(Path.Combine(outputDirectory, "managed-xades-detached.xml"),
        XadesSigner.SignDetached(payloads, signingCertificate, now));
    File.WriteAllBytes(Path.Combine(outputDirectory, "managed-xades-detached.cer"),
        signingCertificate.Export(X509ContentType.Cert));
    return;
}

string output = args.Single();
Directory.CreateDirectory(output);
using var key = RSA.Create(2048);
var request = new CertificateRequest("CN=XmlSecurity.NET Signer Fixture", key,
    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var time = DateTimeOffset.UtcNow;
using var certificate = request.CreateSelfSigned(time.AddDays(-1), time.AddDays(1));
using var input = new MemoryStream(Encoding.UTF8.GetBytes(
    "<t:Payload xmlns:t=\"urn:xmlsecurity:test\" xmlns:unused=\"urn:unused\">one&#xD;two</t:Payload>"));
byte[] signed = XadesSigner.SignEnveloped(input, certificate, time);
File.WriteAllBytes(Path.Combine(output, "managed-enveloped.xml"), signed);
File.WriteAllBytes(Path.Combine(output, "managed-certificate.cer"), certificate.Export(X509ContentType.Cert));
