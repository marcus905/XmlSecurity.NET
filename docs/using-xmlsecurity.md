# Consumer API guide

The package targets `net10.0`. Use the `XmlSecurity.NET` namespace and standard .NET `Stream`, `XmlElement`, `RSA`, and `X509Certificate2` inputs. Use the profile matrix to choose the entry point before parsing or accepting a signature. [Supported profiles](supported-profiles.md)

## Verify an enveloped or enveloping XAdES signature

Pass the trusted document signer certificate and the original XML. The result is the authenticated canonical XML. For an enveloped signature it contains the document with the containing Signature excluded. For an enveloping signature it contains the signed `ds:Object`.

```csharp
using System.Security.Cryptography.X509Certificates;
using XmlSecurity.NET;

using var signer = X509CertificateLoader.LoadCertificateFromFile("trusted-signer.cer");
using var signature = File.OpenRead("signed-document.xml");
var verified = XadesVerifier.VerifySameDocument(signature, signer);
if (verified is null)
    throw new InvalidDataException("The same-document signature could not be verified.");

Console.WriteLine($"Authenticated {verified.Length} bytes");
```

## Verify a detached XAdES signature

Pass the trusted document signer certificate and the exact signed URI-to-bytes bindings. Map each URI to content already selected by the application.

```csharp
using System.Security.Cryptography.X509Certificates;
using XmlSecurity.NET;

using var signer = X509CertificateLoader.LoadCertificateFromFile("trusted-signer.cer");
using var signature = File.OpenRead("signature.xml");
var payloads = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal)
{
    ["invoice.xml"] = File.ReadAllBytes("invoice.xml"),
    ["attachment.bin"] = File.ReadAllBytes("attachment.bin")
};

var verified = XadesVerifier.VerifyDetached(signature, signer, payloads);
if (verified is null)
    throw new InvalidDataException("The detached signature could not be verified.");

foreach (var reference in verified)
    Console.WriteLine($"{reference.Uri} authenticated {reference.DigestInput.Length} bytes");
```

`DigestInput` contains the exact bytes that were digested. For this profile it holds the original payload bytes. For XMLDSIG it can also hold canonical XML or Base64-decoded bytes, depending on the signed transforms. Verification returns the authenticated references in SignedInfo order. The detached XAdES result contains payloads and omits the separately checked SignedProperties reference.

## Verify XAdES archive timestamps

Open the signed XML separately for each operation. For detached signatures provide the same exact content map used for XMLDSIG verification. For enveloped signatures omit the map. Optional TSA certificates are signer candidates kept under caller ownership.

```csharp
using System.Security.Cryptography.X509Certificates;
using XmlSecurity.NET;

using var signer = X509CertificateLoader.LoadCertificateFromFile("trusted-signer.cer");
using var signature = File.OpenRead("signed-archive.xml");
var results = XadesVerifier.VerifyArchiveTimestamps(signature, signer);
if (results is null || results.Any(result =>
    result.ImprintStatus != XadesTimestampImprintStatus.Match || !result.TokenSignatureValid))
{
    throw new InvalidDataException("The archive timestamps could not be verified.");
}
```

The method authenticates the XMLDSIG signature and its XAdES certificate binding before returning results. Each item reports one token with a zero-based archive container index, the optional XML ID, and the token index. A matching imprint means the token covers the reconstructed bytes at that archive's position. `TokenSignatureValid` means the runtime verified the RFC 3161 token using an eligible available signer certificate. Supply additional certificates through `signerCandidates` when needed. The application still decides which TSA and chains to trust, whether evidence is adequate, and which XAdES or eIDAS policy applies. Use `VerifySignatureTimestamps` to check the separate SignatureValue timestamps.

## Handle inputs, results and failures

- For DOM XMLDSIG, preserve whitespace, disable external resolution when loading input, and keep the original document unchanged during verification. Choose the Signature element according to your application's document schema. Use the returned authenticated reference bytes for decisions that depend on the signed content.
- Stream APIs read from the current position and leave streams open. Use separate input and output streams and discard partial output on a failed streaming write. Detached raw and Base64 streams run to EOF. Set a caller budget when reading input of unknown size.
- Ordinary verification failures use `null` or `false` according to the method. Argument and I/O errors can propagate. Signing and augmentation can throw on invalid input. A returned archive or signature timestamp list is a technical report. Check each item before accepting it.
- Evidence extraction gives you embedded certificate, CRL, OCSP, and token material. Prefer `ArchiveTimestamps` for the whole renewal history. Its singular counterpart returns the first archive.

## Existing callers

`SameDocumentVerifier.VerifyXadesPayload` forwards to `XadesVerifier.VerifySameDocument`. `VerifiedXmlReference.CanonicalOctets` and `DigestInput` expose the same memory, and the original constructor and deconstruction still use `CanonicalOctets`.
