# XmlSecurity.NET

XmlSecurity.NET is a managed XML security library for .NET 10 LTS. It supports bounded DOM and streaming XML signatures, XML Encryption, and XAdES Baseline B signatures and long-term evidence workflows. Its goal is dependable interoperability with the XMLDSIG and XAdES profiles used in eIDAS workflows.

XmlSecurity.NET includes its XPath Filter 2.0 and Canonical XML 1.1 implementations in the main NuGet package. The library uses .NET cryptographic primitives and implements its own XMLDSIG reference processing and transform selection.

The prerelease is available on [NuGet.org](https://www.nuget.org/packages/XmlSecurity.NET).

The application supplies the trusted keys, certificates, and detached bytes. It also owns chain trust, revocation, Trusted Lists, and qualification policy.

## Choose an API

| Task | Start with |
| --- | --- |
| Verify or sign an XMLDSIG signature | `DomXmlSignature` |
| Verify or sign detached XAdES Baseline B | `XadesVerifier.VerifyDetached` and `XadesSigner.SignDetached` |
| Verify enveloped or enveloping XAdES Baseline B | `XadesVerifier.VerifySameDocument` |
| Sign enveloped XAdES Baseline B | `XadesSigner.SignEnveloped` |
| Read, check, add, or renew XAdES evidence | `XadesEvidenceReader`, `XadesVerifier`, and `XadesAugmenter` |
| Encrypt or decrypt XML element or content | `XmlElementEncryption` |

- [Consumer API guide](docs/using-xmlsecurity.md)
- [Supported profiles and limits](docs/supported-profiles.md)
- [Interoperability and provenance](docs/interoperability.md)
- [Security policy](SECURITY.md)

## Build

Use the .NET 10 SDK pinned in [global.json](global.json). The transform implementation builds from this repository's source. Java is only required for the independent oracles.

```powershell
dotnet build XmlSecurity.NET.slnx --disable-build-servers -m:1
dotnet test XmlSecurity.NET.slnx --no-build --no-restore --disable-build-servers -m:1
dotnet pack src/XmlSecurity.NET/XmlSecurity.NET.csproj -c Release -o .artifacts
```

The project uses the [MIT license](LICENSE).
