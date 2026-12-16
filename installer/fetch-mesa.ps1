# Downloads Mesa3D for Windows (llvmpipe, software OpenGL) and copies the two
# DLLs needed by the simple version into installer/payload/.
# Source: https://github.com/pal1000/mesa-dist-win (release 26.3.1, MSVC x64).

$ErrorActionPreference = "Stop"

$dest = $PSScriptRoot
$tmp = Join-Path $env:TEMP "prosto-podpis-mesa"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

$archive = Join-Path $tmp "mesa.7z"
$7z = Join-Path $tmp "7zr.exe"
if (-not (Test-Path $7z)) {
    Write-Host "Downloading 7zr.exe..."
    & curl.exe -fL -s -o $7z "https://www.7-zip.org/a/7zr.exe"
    if ($LASTEXITCODE -ne 0) { exit 1 }
}
if (-not (Test-Path $archive)) {
    Write-Host "Downloading Mesa3D 26.3.1 (66 MB)..."
    & curl.exe -fL -s -o $archive "https://github.com/pal1000/mesa-dist-win/releases/download/26.3.1/mesa3d-26.3.1-release-msvc.7z"
    if ($LASTEXITCODE -ne 0) { exit 1 }
}

$extract = Join-Path $tmp "x64"
New-Item -ItemType Directory -Force -Path $extract | Out-Null
& $7z e $archive "-o$extract" "x64\opengl32.dll" "x64\libgallium_wgl.dll" -y | Out-Null
if ($LASTEXITCODE -ne 0) { exit 1 }

Copy-Item (Join-Path $extract "opengl32.dll") (Join-Path $dest "opengl32.dll") -Force
Copy-Item (Join-Path $extract "libgallium_wgl.dll") (Join-Path $dest "libgallium_wgl.dll") -Force
Write-Host "Mesa DLLs ready in $dest"
exit 0
