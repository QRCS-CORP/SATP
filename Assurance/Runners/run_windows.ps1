# Public SATP PowerShell runner. Requires VS2022, CMake and a separate pinned QSC source.
param(
    [Parameter(Mandatory=$true)][string]$QscRoot,
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path (Join-Path $QscRoot 'qsccommon.h'))) {
    throw 'QscRoot must contain qsccommon.h'
}
foreach ($profile in @('RCS','AES-GCM')) {
    $id = $profile.ToLowerInvariant().Replace('-','_')
    $build = Join-Path $Root "build/assurance/vs-$id"
    New-Item -ItemType Directory -Force -Path $build | Out-Null
    & cmake -S $Root -B $build -G 'Visual Studio 17 2022' -A x64 "-DQSC_ROOT=$QscRoot" "-DSATP_CIPHER=$profile"
    if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed' }
    & cmake --build $build --config Release
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    & ctest --test-dir $build -C Release --output-on-failure --no-tests=error
    if ($LASTEXITCODE -ne 0) { throw 'CTest failed' }
}
