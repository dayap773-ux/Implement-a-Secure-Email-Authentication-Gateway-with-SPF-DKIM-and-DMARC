param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string] $Selector,

    [string] $OutputDirectory = (Join-Path (Get-Location) 'dkim-keys')
)

$ErrorActionPreference = 'Stop'
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    throw 'OpenSSL was not found. Install OpenSSL or use your mail provider DKIM key generator.'
}

$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null
$privateKey = Join-Path $resolvedOutput "$Selector.private.pem"
$publicKey = Join-Path $resolvedOutput "$Selector.public.txt"

& $openssl.Source genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $privateKey
if ($LASTEXITCODE -ne 0) { throw 'OpenSSL failed to generate the private key.' }
& $openssl.Source rsa -in $privateKey -RSAPublicKey_out -outform DER -out (Join-Path $resolvedOutput "$Selector.public.der")
if ($LASTEXITCODE -ne 0) { throw 'OpenSSL failed to derive the public key.' }
$derPath = Join-Path $resolvedOutput "$Selector.public.der"
$publicBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($derPath))
"v=DKIM1; k=rsa; p=$publicBase64" | Set-Content -Path $publicKey -Encoding ascii
Remove-Item -LiteralPath $derPath

Write-Output "Private key: $privateKey (keep secret; restrict file access)"
Write-Output "Public DNS TXT value: $publicKey"
Write-Output "Publish at: $Selector._domainkey.<your-domain>"
