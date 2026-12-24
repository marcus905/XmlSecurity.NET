param(
    [Parameter(Mandatory)] [string] $DssClasspath,
    [string] $OutputDirectory = '.artifacts/encryption-oracle'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$out = $OutputDirectory
$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$dss = "$fixtures/xades-enveloped.xml"
$oracle = 'tests/oracle/EncryptionOracle.java'
$verify = 'tests/oracle/GenerateXadesFixture.java'

java --class-path $DssClasspath $oracle --encrypt $dss "$out/santuario-encrypted.xml"
dotnet run --project tests/oracle/SignForOracle --no-restore --disable-build-servers -- --decrypt "$out/santuario-encrypted.xml" "$out/dss-recovered.xml"
if ((Get-FileHash $dss).Hash -ne (Get-FileHash "$out/dss-recovered.xml").Hash) {
    throw 'The recovered DSS fixture differs from its original bytes.'
}
java --class-path $DssClasspath $verify --verify "$out/dss-recovered.xml" "$fixtures/xades-enveloped.cer"

dotnet run --project tests/oracle/SignForOracle --no-restore --disable-build-servers -- $out
dotnet run --project tests/oracle/SignForOracle --no-restore --disable-build-servers -- --encrypt "$out/managed-enveloped.xml" "$out/managed-encrypted.xml"
java --class-path $DssClasspath $oracle --decrypt "$out/managed-encrypted.xml" "$out/managed-recovered.xml"
if ((Get-FileHash "$out/managed-enveloped.xml").Hash -ne (Get-FileHash "$out/managed-recovered.xml").Hash) {
    throw 'The recovered managed signature differs from its original bytes.'
}
java --class-path $DssClasspath $verify --verify "$out/managed-recovered.xml" "$out/managed-certificate.cer"

Write-Output 'Both directions preserved exact plaintext bytes and passed DSS Baseline B diagnostics.'
