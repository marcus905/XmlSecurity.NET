param(
    [Parameter(Mandatory)] [string] $Feed,
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [string] $Sha256
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$feedPath = (Resolve-Path $Feed).Path
$package = Join-Path $feedPath "XmlSecurity.NET.$Version.nupkg"
if ((Get-FileHash $package).Hash -ne $Sha256) { throw 'Downloaded package hash mismatch.' }

$tests = 'tests/XmlSecurity.NET.Tests/XmlSecurity.NET.Tests.csproj'
$runner = 'tests/oracle/SignForOracle/SignForOracle.csproj'
$env:CandidateVersion = $Version
$config = Join-Path $feedPath 'NuGet.Config'
@'
<configuration>
  <packageSources>
    <clear />
    <add key="candidate" value="." />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="candidate"><package pattern="XmlSecurity.NET" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
'@ | Set-Content $config
foreach ($project in $tests, $runner) {
    dotnet restore $project --configfile $config
}
$cache = (dotnet nuget locals global-packages --list) -replace '^global-packages: ', ''
$restored = Join-Path $cache "xmlsecurity.net/$Version/xmlsecurity.net.$Version.nupkg"
if ((Get-FileHash $restored).Hash -ne $Sha256) { throw 'Restored package hash mismatch.' }
Write-Output "Testing XmlSecurity.NET $Version SHA-256 $Sha256"
dotnet test $tests -c Release --no-restore
dotnet build $runner --no-restore

$tools = (New-Item -ItemType Directory -Force .artifacts/oracles).FullName
$classFile = Join-Path $tools 'dss-classpath.txt'
$plugin = 'org.apache.maven.plugins:maven-dependency-plugin:3.9.0'
mvn --batch-mode --no-transfer-progress -f tests/oracle/pom.xml "${plugin}:build-classpath" "-Dmdep.outputFile=$classFile"
$dss = (Get-Content $classFile -Raw).Trim()
foreach ($artifact in 'org.apache.santuario:xmlsec:4.0.4', 'commons-codec:commons-codec:1.18.0') {
    mvn --batch-mode --no-transfer-progress "${plugin}:copy" "-Dartifact=$artifact" "-DoutputDirectory=$tools"
}
$santuario = @('xmlsec-4.0.4.jar', 'commons-codec-1.18.0.jar') | ForEach-Object { Join-Path $tools $_ }
$santuario = $santuario -join [IO.Path]::PathSeparator

./tests/oracle/Test-XadesLtAugmentation.ps1 -DssClasspath $dss -Archive -OutputDirectory .artifacts/first-archive
./tests/oracle/Test-XadesLtAugmentation.ps1 -DssClasspath $dss -Renewal -OutputDirectory .artifacts/renewal
./tests/oracle/Test-SameDocumentStreaming.ps1 -SantuarioClasspath $santuario
./tests/oracle/Test-EnvelopedStreaming.ps1 -SantuarioClasspath $santuario
./tests/oracle/Test-NamedRecipients.ps1 -SantuarioClasspath $santuario

$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$out = '.artifacts/detached-bb'
dotnet run --project $runner --no-build --no-restore -- --xades-detached $fixtures $out
java --class-path $dss tests/oracle/GenerateXadesFixture.java --verify "$out/managed-xades-detached.xml" "$out/managed-xades-detached.cer" $fixtures
$out = '.artifacts/stream-base64'
dotnet run --project $runner --no-build --no-restore -- --stream-sign-base64 $fixtures $out
java --class-path $santuario tests/oracle/DetachedSignatureOracle.java --verify-base64 "$out/managed-streamed.xml" "$out/managed-streamed-key.pem" $fixtures
$out = '.artifacts/dom-transitions'
dotnet run --project $runner --no-build --no-restore -- --transitions $fixtures $out
java --class-path $santuario tests/oracle/OctetTransitionOracle.java --verify "$out/managed-transitions.xml" "$out/managed-transitions-key.pem" $fixtures
