param(
    [Parameter(Mandatory)] [string] $SantuarioClasspath,
    [string] $OutputDirectory = '.artifacts/same-document-streaming'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$oracle = 'tests/oracle/DetachedSignatureOracle.java'
$runner = 'tests/oracle/SignForOracle'
$out = $OutputDirectory
New-Item -ItemType Directory -Force $out | Out-Null

java --class-path $SantuarioClasspath $oracle --generate-same-stream "$fixtures/same-stream-unsigned.xml" $out
dotnet run --project $runner --no-restore --disable-build-servers -- --verify-same-stream "$out/same-stream-santuario.xml" "$out/same-stream-santuario-key.pem" "$out/managed-read.c14n"

dotnet run --project $runner --no-restore --disable-build-servers -- --sign-same-stream "$fixtures/same-stream-unsigned.xml" "$out/same-stream-managed.xml" "$out/same-stream-managed-key.pem"
java --class-path $SantuarioClasspath $oracle --verify-same-stream "$out/same-stream-managed.xml" "$out/same-stream-managed-key.pem" "$out/santuario-read.c14n"

$expected = [IO.File]::ReadAllBytes((Resolve-Path "$fixtures/same-stream-expected.c14n").Path)
foreach ($file in 'same-stream-expected.c14n', 'managed-read.c14n', 'santuario-read.c14n') {
    $actual = [IO.File]::ReadAllBytes((Resolve-Path "$out/$file").Path)
    if (-not [Linq.Enumerable]::SequenceEqual[byte]($expected, $actual)) {
        throw "Canonical bytes differ in $file."
    }
}

$multiple = "$fixtures/same-stream-multiple"
$santuarioFile = "$out/same-stream-multiple-santuario.xml"
$santuarioKey = "$out/same-stream-multiple-santuario-key.pem"
java --class-path $SantuarioClasspath $oracle --generate-same-stream "$multiple-unsigned.xml" $out beta alpha
dotnet run --project $runner --no-restore --disable-build-servers -- --verify-same-stream $santuarioFile $santuarioKey "$out/managed-multiple" alpha beta

$managedFile = "$out/same-stream-multiple-managed.xml"
$managedKey = "$out/same-stream-multiple-managed-key.pem"
dotnet run --project $runner --no-restore --disable-build-servers -- --sign-same-stream "$multiple-unsigned.xml" $managedFile $managedKey alpha beta
java --class-path $SantuarioClasspath $oracle --verify-same-stream $managedFile $managedKey "$out/santuario-multiple" alpha beta

foreach ($id in 'alpha', 'beta') {
    $expected = [IO.File]::ReadAllBytes((Resolve-Path "$multiple-expected-$id.c14n").Path)
    foreach ($prefix in 'same-stream-multiple-expected', 'managed-multiple', 'santuario-multiple') {
        $file = "$out/$prefix-$id.c14n"
        $actual = [IO.File]::ReadAllBytes((Resolve-Path $file).Path)
        if (-not [Linq.Enumerable]::SequenceEqual[byte]($expected, $actual)) {
            throw "Canonical bytes differ in $file."
        }
    }
}
Write-Output 'Both signature directions verified and matched the exact canonical bytes of each single or multiple reference.'
