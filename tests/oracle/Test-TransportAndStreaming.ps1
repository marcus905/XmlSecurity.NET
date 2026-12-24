param(
    [Parameter(Mandatory)] [string] $SantuarioClasspath,
    [string] $OutputDirectory = '.artifacts/transport-streaming'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$out = $OutputDirectory
New-Item -ItemType Directory -Force $out | Out-Null
$keys = New-Item -ItemType Directory -Force (Join-Path $out ([Guid]::NewGuid().ToString('N')))
$public = Join-Path $keys.FullName 'recipient-public.pem'
$private = Join-Path $keys.FullName 'recipient-private.pem'
$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$encryption = 'tests/oracle/EncryptionOracle.java'
$runner = 'tests/oracle/SignForOracle'
'<a xmlns="urn:demo"/>text<!--comment--><b/>' | Set-Content "$out/content.xml"
try {
    dotnet run --project $runner --no-restore --disable-build-servers -- --transport-keys $keys.FullName
    java --class-path $SantuarioClasspath $encryption --wrap-content "$out/content.xml" "$out/java.xml" $public
    dotnet run --project $runner --no-restore --disable-build-servers -- --unwrap-content $private "$out/java.xml" "$out/java-recovered.xml"
    dotnet run --project $runner --no-restore --disable-build-servers -- --wrap-content $public "$out/content.xml" "$out/managed.xml"
    java --class-path $SantuarioClasspath $encryption --unwrap-content "$out/managed.xml" "$out/managed-recovered.xml" $private
    $expected = (Get-FileHash "$out/content.xml").Hash
    foreach ($candidate in 'java-recovered.xml','managed-recovered.xml') {
        if ((Get-FileHash "$out/$candidate").Hash -ne $expected) {
            throw "Recovered content differs in $candidate."
        }
    }

    dotnet run --project $runner --no-restore --disable-build-servers -- --stream-sign $fixtures $out
    java --class-path $SantuarioClasspath tests/oracle/DetachedSignatureOracle.java --verify "$out/managed-streamed.xml" "$out/managed-streamed-key.pem" $fixtures
    Write-Output 'Both content encryption directions recovered identical bytes. Santuario verified the streamed references.'
}
finally {
    if (Test-Path -LiteralPath $private) {
        Remove-Item -LiteralPath $private
    }
}
