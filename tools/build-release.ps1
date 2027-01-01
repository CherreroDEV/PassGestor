# Compila los artefactos publicables en ./artifacts: instaladores, version portable y hashes.
# Uso: pwsh tools/build-release.ps1      (requiere Rust, Node, MSVC Build Tools y 7-Zip)
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot "..")

npm ci
node tools/third-party.mjs --check
npx tauri build -- --locked

$version = (Get-Content src-tauri/tauri.conf.json -Raw | ConvertFrom-Json).version
$out = New-Item -ItemType Directory -Force artifacts
Get-ChildItem $out -File | Where-Object Name -Match "^(PassGestor_|SHA256SUMS)" | Remove-Item
Copy-Item "target/release/bundle/nsis/PassGestor_${version}_x64-setup.exe", "target/release/bundle/msi/PassGestor_${version}_x64_es-ES.msi" $out

# El portable es el mismo ejecutable con `portable.flag`, que guarda las preferencias a su lado.
$stage = Join-Path ([IO.Path]::GetTempPath()) "passgestor-$([guid]::NewGuid())/PassGestor"
New-Item -ItemType Directory $stage | Out-Null
Copy-Item target/release/passgestor.exe, THIRD-PARTY-LICENSES.txt $stage
Copy-Item LICENSE "$stage/LICENSE.txt"
Copy-Item crates/vault-core/wordlists/LICENSES.md "$stage/WORDLIST-LICENSES.md"
New-Item "$stage/portable.flag" | Out-Null
Compress-Archive $stage "$out/PassGestor_${version}_x64-portable.zip"
Remove-Item -Recurse (Split-Path $stage)

Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
} | Set-Content "$out/SHA256SUMS.txt"

& "$PSScriptRoot/check-artifacts.ps1" -Folder $out
