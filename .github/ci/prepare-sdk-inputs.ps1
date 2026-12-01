param(
  [switch]$Resolve,
  [ValidatePattern('^[a-z0-9]+(-[a-z0-9]+)+$')][string]$SdkPlatform
)

$ErrorActionPreference = 'Stop'
$root = if ($SdkPlatform) { 'build/dependencies' } else { 'build/ci-inputs' }
$infrastructure = if ($SdkPlatform) {
  $env:VCPKG_CACHE_REPOSITORY_ROOT
} else {
  'build/ci-infrastructure/vcpkg-cache'
}
$reader = Join-Path $infrastructure 'scripts/restore-native-dependency.py'

function Get-SaltsBaseRelease {
  if ($env:SALTS_BASE_VERSION -cnotmatch '^\d+\.\d+\.\d+$') {
    throw 'SALTS_BASE_VERSION must select an exact stable version without the v prefix'
  }
  $reply = & gh api "repos/qigao/salts-base/releases/tags/v$env:SALTS_BASE_VERSION"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  $release = $reply | ConvertFrom-Json
  $stable = $release.tag_name -match '^v(\d+\.\d+\.\d+)$'
  if ($release.draft -or $release.prerelease -or -not $stable -or
      $release.tag_name -cne "v$env:SALTS_BASE_VERSION") {
    throw 'A stable SaltsBase semantic-version release is required'
  }
  $version = $Matches[1]
  $manifest = @($release.assets | Where-Object name -eq "salts-base-$version-manifest.json")
  if ($manifest.Count -ne 1 -or $manifest[0].digest -cnotmatch '^sha256:([0-9a-f]{64})$') {
    throw 'The SaltsBase release must provide one SHA-256-qualified manifest'
  }
  @{version=$version; tag=$release.tag_name; manifest=$manifest[0]; assets=$release.assets}
}

function Get-LockedArchive([string]$Name, [string]$Url, [string]$Hash) {
  $lock = "$root/locks/$Name.lock.json"
  @{schema=1; source=@{kind='url'; url=$Url}; sha256=$Hash} |
    ConvertTo-Json -Depth 4 | Set-Content $lock -Encoding utf8
  & python $reader download $lock --destination "$root/blobs"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Get-ReleaseAsset($Asset) {
  $hash = $Asset.digest.Substring('sha256:'.Length)
  & python .github/ci/download-release-asset.py $Asset.browser_download_url `
    $hash $Asset.size "$root/blobs" --infrastructure $infrastructure | Out-Host
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  "$root/blobs/$hash"
}

function Read-SaltsBaseManifest($Release, [string]$Path) {
  $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
  if ($manifest.schemaVersion -ne 1 -or $manifest.name -cne 'SaltsBase' -or
      $manifest.repository -cne 'https://github.com/qigao/salts-base' -or
      $manifest.version -cne $Release.version -or $manifest.tag -cne $Release.tag -or
      $manifest.ci.conclusion -cne 'success') {
    throw 'Invalid or unqualified SaltsBase release manifest'
  }
  $manifest
}

function Get-SaltsBaseArchive($Release, $Manifest, [string]$Profile) {
  $sdk = @($Manifest.sdks | Where-Object platform -ceq $Profile)
  if ($sdk.Count -ne 1) { throw "SaltsBase $($Release.version) has no SDK for $Profile" }
  $sdk = $sdk[0]
  if ($sdk.file -cne "salts-base-$($Release.version)-$Profile.tar") {
    throw 'Unexpected SaltsBase archive name'
  }
  $asset = @($Release.assets | Where-Object name -ceq $sdk.file)
  if ($asset.Count -ne 1 -or $asset[0].digest -cne "sha256:$($sdk.sha256)" -or
      $asset[0].size -ne $sdk.sizeBytes) {
    throw "SaltsBase manifest does not match release asset $($sdk.file)"
  }
  Get-ReleaseAsset $asset[0]
}

if ($SdkPlatform) {
  $release = Get-SaltsBaseRelease
  $manifest = Read-SaltsBaseManifest $release (Get-ReleaseAsset $release.manifest)
  $prefix = [IO.Path]::GetFullPath("$root/salts-base-$($release.version)-$SdkPlatform")
  if (Test-Path -LiteralPath $prefix) {
    throw "SaltsBase SDK destination already exists: $prefix"
  }
  $archive = Get-SaltsBaseArchive $release $manifest $SdkPlatform
  $stage = "$prefix.tmp-$([Guid]::NewGuid())"
  & slate fs mkdir $stage
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  try {
    & slate fs copy $archive "$stage/sdk.tar"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & slate fs unpack "$stage/sdk.tar" "$stage/sdk"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $core = Get-Content -LiteralPath "$stage/sdk/share/slate/salts/pkg.json" -Raw | ConvertFrom-Json
    if ($core.version -cne $release.version) { throw 'Restored SaltsBase package version mismatch' }
    [IO.Directory]::Move("$stage/sdk", $prefix)
  } finally {
    [IO.Directory]::Delete($stage, $true)
  }
  "SALTS_BASE_ROOT=$($prefix.Replace('\', '/'))"
  return
}

$matrix = Get-Content .github/ci/sdk-matrix.json -Raw | ConvertFrom-Json
if ($Resolve) {
  New-Item -ItemType Directory -Path $root -Force | Out-Null
  $release = Get-SaltsBaseRelease
  $release | ConvertTo-Json -Depth 12 | Set-Content "$root/salts-base-release.json" -Encoding utf8
  "matrix=$($matrix | ConvertTo-Json -Depth 8 -Compress)" >> $env:GITHUB_OUTPUT
  "manifest_sha256=$($release.manifest.digest.Substring('sha256:'.Length))" >> $env:GITHUB_OUTPUT
  return
}

New-Item -ItemType Directory -Path "$root/locks" -Force | Out-Null
$release = Get-Content "$root/salts-base-release.json" -Raw | ConvertFrom-Json
$manifestPath = Get-ReleaseAsset $release.manifest
$manifest = Read-SaltsBaseManifest $release $manifestPath
Copy-Item -LiteralPath $manifestPath -Destination "$root/salts-base-manifest.json"
foreach ($profile in ($matrix.include.sdk | Sort-Object -Unique)) {
  Get-SaltsBaseArchive $release $manifest $profile | Out-Null
}

foreach ($triplet in ($matrix.include.triplet | Sort-Object -Unique)) {
  & python $reader resolve-release "slates/dependencies/$triplet.lock.json" `
    --output-lock "$root/locks/$triplet.lock.json"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & python $reader download "$root/locks/$triplet.lock.json" --destination "$root/blobs"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$contract = Get-Content "$infrastructure/compiler-contracts/release-obfuscation.json" -Raw | ConvertFrom-Json
$compiler = $contract.sources.'llvm-mingw'
$compilerHosts = @($matrix.include | Where-Object compiler -eq 'llvm-mingw' | ForEach-Object { "windows-$($_.target)" } | Sort-Object -Unique)
foreach ($compilerHost in $compilerHosts) {
  $asset = @($compiler.assets | Where-Object host -eq $compilerHost)
  if ($asset.Count -ne 1) { throw "One locked LLVM-MinGW compiler is required for $compilerHost" }
  $url = "https://github.com/$($compiler.repository)/releases/download/$($compiler.release_tag)/$($asset[0].name)"
  Get-LockedArchive "$compilerHost-compiler" $url $asset[0].sha256
}
"SaltsBase $($release.version): $($manifest.commit); producer CI $($manifest.ci.runId). Native SDK inputs prepared once for this run." >> $env:GITHUB_STEP_SUMMARY
