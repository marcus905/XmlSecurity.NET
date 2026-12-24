param(
    [Parameter(Mandatory)] [string] $SantuarioClasspath,
    [string] $OutputDirectory = '.artifacts/enveloped-streaming'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$oracle = 'tests/oracle/DetachedSignatureOracle.java'
$runner = 'tests/oracle/SignForOracle'
$out = $OutputDirectory
New-Item -ItemType Directory -Force $out | Out-Null

java --class-path $SantuarioClasspath $oracle --generate-enveloped-stream "$fixtures/enveloped-stream-unsigned.xml" $out
dotnet run --project $runner --no-restore --disable-build-servers -- --verify-enveloped-stream "$out/enveloped-stream-santuario.xml" "$out/enveloped-stream-santuario-key.pem" "$out/managed-read.c14n"

dotnet run --project $runner --no-restore --disable-build-servers -- --sign-enveloped-stream "$fixtures/enveloped-stream-unsigned.xml" "$out/enveloped-stream-managed.xml" "$out/enveloped-stream-managed-key.pem"
java --class-path $SantuarioClasspath $oracle --verify-enveloped-stream "$out/enveloped-stream-managed.xml" "$out/enveloped-stream-managed-key.pem" "$out/santuario-read.c14n"

$expected = [IO.File]::ReadAllBytes((Resolve-Path "$fixtures/enveloped-stream-expected.c14n").Path)
foreach ($file in 'enveloped-stream-expected.c14n', 'managed-read.c14n', 'santuario-read.c14n') {
    $actual = [IO.File]::ReadAllBytes((Resolve-Path "$out/$file").Path)
    if (-not [Linq.Enumerable]::SequenceEqual[byte]($expected, $actual)) {
        throw "Canonical bytes differ in $file."
    }
}
Write-Output 'Both signature directions verified and matched the exact whole-document canonical bytes.'
