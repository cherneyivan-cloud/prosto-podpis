# Сборка установщика «Просто Подпись».
#
# Кладёт в payload/ свежие Podpis.exe (и его копию Podpis-Simple.exe),
# Podpis-cli.exe, PDF, библиотеки Mesa (простая версия) и собирает
# ProstoPodpis-Setup.exe.

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root "cryptoline-standalone"
$payload = Join-Path $PSScriptRoot "payload"

Write-Host "1/5 Подпись приложения…"
Push-Location $app
cargo build --release --message-format short
Pop-Location

Write-Host "2/5 Подпись CLI…"
Push-Location (Join-Path $root "cryptoline-rust")
cargo build --release --message-format short
Pop-Location

Write-Host "3/5 Подготовка файлов установки…"
New-Item -ItemType Directory -Force -Path $payload | Out-Null
Copy-Item (Join-Path $app "target\release\Podpis.exe") (Join-Path $payload "Podpis.exe") -Force
# Простая версия — та же программа; запускается как Podpis-Simple.exe рядом
# с библиотеками Mesa (opengl32.dll + libgallium_wgl.dll) в подпапке simple.
Copy-Item (Join-Path $payload "Podpis.exe") (Join-Path $payload "Podpis-Simple.exe") -Force
Copy-Item (Join-Path $app "target\release\Podpis-cli.exe") (Join-Path $payload "Podpis-cli.exe") -Force
$pdf = Get-ChildItem (Join-Path $app "docs") -Filter *.pdf | Select-Object -First 1
Copy-Item $pdf.FullName (Join-Path $payload "manual.pdf") -Force
Copy-Item (Join-Path $app "assets\app_icon.ico") (Join-Path $PSScriptRoot "assets\setup.ico") -Force

if (-not ((Test-Path (Join-Path $payload "opengl32.dll")) -and (Test-Path (Join-Path $payload "libgallium_wgl.dll")))) {
    Write-Host "    Загрузка Mesa (программный OpenGL)…"
    & (Join-Path $PSScriptRoot "fetch-mesa.ps1")
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подготовить Mesa" }
}

Write-Host "4/5 Сборка установщика…"
Push-Location $PSScriptRoot
cargo build --release --message-format short
Pop-Location

$setup = Join-Path $PSScriptRoot "target\release\ProstoPodpis-Setup.exe"
Copy-Item $setup (Join-Path $app "target\release\ProstoPodpis-Setup.exe") -Force
Write-Host "Готово: $setup"
