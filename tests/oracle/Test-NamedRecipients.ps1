param(
    [Parameter(Mandatory)] [string] $SantuarioClasspath,
    [string] $OutputDirectory = '.artifacts/named-recipients'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$runner = 'tests/oracle/SignForOracle'
$oracle = 'tests/oracle/EncryptionOracle.java'
$out = $OutputDirectory
$keys = Join-Path $out ([Guid]::NewGuid().ToString('N'))
$first = Join-Path $keys 'First'
$second = Join-Path $keys 'Second'

try {
    foreach ($directory in $first, $second) {
        dotnet run --project $runner --no-restore --disable-build-servers -- --transport-keys $directory
    }
    $public = "$first/recipient-public.pem", "$second/recipient-public.pem"
    foreach ($type in 'Element', 'Content') {
        $plain = "$out/$type-plain.xml"
        $fragment = '<a xmlns="urn:demo">café</a><!--comment--><b/>'
        if ($type -eq 'Element') { $fragment = "<root>$fragment</root>" }
        Set-Content -LiteralPath $plain -Value $fragment -Encoding utf8 -NoNewline
        $santuario = "$out/$type-santuario.xml"
        $managed = "$out/$type-managed.xml"
        java --class-path $SantuarioClasspath $oracle --wrap-recipients $plain $santuario $type @public
        dotnet run --project $runner --no-restore --disable-build-servers -- --wrap-recipients $type $plain $managed @public
        $expected = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $plain).Path)
        foreach ($name in 'First', 'Second') {
            $private = "$keys/$name/recipient-private.pem"
            $fromSantuario = "$out/$type-santuario-$name.xml"
            $fromManaged = "$out/$type-managed-$name.xml"
            dotnet run --project $runner --no-restore --disable-build-servers -- --unwrap-recipient $type $santuario $fromSantuario $private $name
            java --class-path $SantuarioClasspath $oracle --unwrap-recipient $managed $fromManaged $private $name $type
            foreach ($path in $fromSantuario, $fromManaged) {
                $actual = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $path).Path)
                if (-not [Linq.Enumerable]::SequenceEqual[byte]($expected, $actual)) {
                    throw "Recovered plaintext differs in $path."
                }
            }
        }
    }
    Write-Output 'Both implementations recovered exact Element and Content bytes for both recipients.'
}
finally {
    foreach ($directory in $first, $second) {
        $private = Join-Path $directory 'recipient-private.pem'
        if (Test-Path -LiteralPath $private) {
            Remove-Item -LiteralPath $private
        }
    }
}
