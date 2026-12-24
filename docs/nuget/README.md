# XmlSecurity.NET

XmlSecurity.NET provides XML signatures, XML Encryption, and XAdES Baseline B and long-term evidence workflows for .NET 10. XPath Filter 2.0 and Canonical XML 1.1 ship in the package. This prerelease covers the documented profiles.

## Quick start

Install the package from a NuGet source that carries this version.

```shell
dotnet add package XmlSecurity.NET --version 0.1.0-rc.3
```

Verify a supported enveloped XAdES signature using a signer certificate your application already trusts.

```csharp
using System;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using XmlSecurity.NET;

using var signer = X509CertificateLoader.LoadCertificateFromFile("trusted-signer.cer");
using var signature = File.OpenRead("signed-document.xml");
var verified = XadesVerifier.VerifySameDocument(signature, signer);
if (verified is null)
    throw new InvalidDataException("The same-document signature could not be verified.");

Console.WriteLine($"Authenticated {verified.Length} bytes");
```

The verifier returns the authenticated canonical XML. The application supplies trusted certificates and owns chain validation, revocation decisions, and eIDAS qualification.

## Documentation

- [API guide and examples](https://github.com/marcus905/XmlSecurity.NET/blob/main/docs/using-xmlsecurity.md)
- [Supported profiles and limits](https://github.com/marcus905/XmlSecurity.NET/blob/main/docs/supported-profiles.md)
- [Interoperability and provenance](https://github.com/marcus905/XmlSecurity.NET/blob/main/docs/interoperability.md)
- [Security policy](https://github.com/marcus905/XmlSecurity.NET/blob/main/SECURITY.md)
- [MIT license](https://github.com/marcus905/XmlSecurity.NET/blob/main/LICENSE)
