# Interoperability and provenance

The test fixtures are synthetic and use test-only identities. Apache Santuario and European Commission DSS are independent Java test engines. They and the fixture corpus are outside the NuGet payload.

| Test engine | Coverage |
| --- | --- |
| Santuario 4.0.4 | Two-way XMLDSIG verification and exact digest-input comparisons for DOM transforms, detached references, and the supported streaming profiles. XML Encryption exchanges compare recovered Element and Content bytes for each tested named RSA recipient. |
| DSS 6.5.1 and Santuario 3.0.6 | XAdES Baseline B signatures, embedded LT evidence, and archive timestamp creation and renewal. The archive tests cover enveloped CRL and detached OCSP cases and compare the signed reference bytes before and after the operation. |

These are profile-specific interoperability checks. See [supported profiles](supported-profiles.md) for what the library accepts.

One XPath Filter 2.0 case produces different digest input in Santuario 4.0.4 and the JDK provider. For the tested shortname reference, their ancestor intersect selector yielded a truncated node-set serialization. XmlSecurity.NET applies the W3C subtree intersection to the shortname input. The fixture that intersects the referenced element directly yields matching bytes. [XPath Filter 2.0 processing model](https://www.w3.org/TR/xmldsig-filter2/#sec-Processing)

## Source and fixture provenance

The transform implementation is project-authored MIT code maintained in this repository under the internal `XmlSecurity.NET.Transforms` namespace. The SHA-256 manifest identifies the transform sources used by the build. [MIT license](../LICENSE) and [Transform manifest](../src/XmlSecurity.NET/Transforms/SHA256SUMS)

The fixture files are project-created synthetic inputs or outputs of the included generators. The public certificates, revocation data and tokens use synthetic test identities. The fixture corpus ships under the repository MIT license. The separate Java oracle dependencies retain their upstream licenses and are resolved for testing. [Fixture checksums](../tests/XmlSecurity.NET.Tests/FIXTURE-SHA256SUMS)

| Fixture family | Inputs and generator |
| --- | --- |
| `same-document.xml`, `public-key.pem`, `fragment-*` | Project XML and test keys generated through `GenerateFixture.java` with the JDK XMLDSIG provider or Santuario. |
| `detached-*`, `mixed-*`, `same-stream-*`, `enveloped-stream-*` | Project XML, binary and Base64 payloads, Santuario signatures and public keys, and canonical byte vectors from `DetachedSignatureOracle.java` and the streaming harnesses. |
| `transforms-*`, `chains-*`, `algorithms/`, `algorithms-unsigned.xml`, `transitions-*` | Project test payloads and Santuario outputs through `TransformSignatureOracle.java`, `AlgorithmSignatureOracle.java`, and `OctetTransitionOracle.java`. |
| `xades-baseline-b.xml`, `xades-certificate.cer`, `xades-enveloped*`, `xades-detached*` | Synthetic B-B signatures and public signer certificates through `GenerateXadesFixture.java` and DSS. |
| `xades-lt-*`, `xades-augment-*`, `xades-upgrade-*`, `xades-archive-*`, `xades-renew-*` | Offline signatures, certificates, test revocation material, timestamps, and expected digests or imprints through `GenerateXadesLtFixtures.java` and DSS. |

Preserve the exact fixture bytes across checkouts. On systems with `sha256sum`, run `sha256sum --check ../FIXTURE-SHA256SUMS` from `tests/XmlSecurity.NET.Tests/Fixtures`.

## Run the archive interoperability checks

Use the .NET 10 SDK, Java 21, Maven and PowerShell. From the repository root, restore the managed oracle runner and use its pinned Maven project to resolve the DSS classpath.

```powershell
dotnet restore tests/oracle/SignForOracle
New-Item -ItemType Directory -Force .artifacts | Out-Null
$classFile = Join-Path $PWD '.artifacts/dss-classpath.txt'
mvn --batch-mode --no-transfer-progress -f tests/oracle/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath "-Dmdep.outputFile=$classFile"
$dssClasspath = (Get-Content -Raw $classFile).Trim()
./tests/oracle/Test-XadesLtAugmentation.ps1 -DssClasspath $dssClasspath -Archive -OutputDirectory .artifacts/first-archive
./tests/oracle/Test-XadesLtAugmentation.ps1 -DssClasspath $dssClasspath -Renewal -OutputDirectory .artifacts/archive-renewal
```
