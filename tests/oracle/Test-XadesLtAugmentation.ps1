param(
    [Parameter(Mandatory)] [string] $DssClasspath,
    [string] $OutputDirectory = '.artifacts/xades-lt-augmentation',
    [switch] $BaselineT,
    [switch] $Archive,
    [switch] $Renewal
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$fixtures = 'tests/XmlSecurity.NET.Tests/Fixtures'
$out = $OutputDirectory
New-Item -ItemType Directory -Force $out | Out-Null
foreach ($file in 'detached-payload.xml', 'detached-payload.bin') {
    Copy-Item -LiteralPath "$fixtures/$file" $out
}

$generate = '--augmentation'
$verify = '--verify-augmentation'
$run = '--augment-xades-lt'
$prefix = 'xades-augment'
$precursor = '-bb'
if ($Renewal) {
    $generate = '--renew-archive'
    $verify = '--verify-renewal'
    $run = '--renew-xades-archive'
    $prefix = 'xades-renew'
    $precursor = ''
} elseif ($Archive) {
    $generate = '--archive'
    $verify = '--verify-archive'
    $run = '--archive-xades-lt'
    $prefix = 'xades-archive'
    $precursor = ''
} elseif ($BaselineT) {
    $generate = '--augmentation-t'
    $verify = '--verify-augmentation-t'
    $run = '--upgrade-xades-lt'
    $prefix = 'xades-upgrade'
    $precursor = '-bt'
}
java --class-path $DssClasspath tests/oracle/GenerateXadesLtFixtures.java $out $generate
dotnet run --project tests/oracle/SignForOracle --no-restore --disable-build-servers -- $run $out
java --class-path $DssClasspath tests/oracle/GenerateXadesLtFixtures.java $out $verify

java --class-path $DssClasspath tests/oracle/GenerateXadesFixture.java --compare-references "$out/$prefix-crl$precursor.xml" "$out/$prefix-crl-managed.xml" "$out/$prefix-crl.cer"
java --class-path $DssClasspath tests/oracle/GenerateXadesFixture.java --compare-references "$out/$prefix-ocsp$precursor.xml" "$out/$prefix-ocsp-managed.xml" "$out/$prefix-ocsp.cer" $out
