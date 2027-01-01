# Comprueba los artefactos publicables. Falla si encuentra una sola ruta o identidad del
# equipo de compilacion, tanto en los instaladores como en los archivos que contienen.
# Uso: pwsh tools/check-artifacts.ps1 [-Folder artifacts]      (requiere 7-Zip)
param([string]$Folder = (Join-Path $PSScriptRoot "../artifacts"))
$ErrorActionPreference = "Stop"
# `git config` devuelve 1 si no hay identidad global, lo normal en integracion continua.
$PSNativeCommandUseErrorActionPreference = $false
$latin = [Text.Encoding]::Latin1
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$problems = [Collections.Generic.List[string]]::new()
function Assert($ok, $text) { if ($ok) { "  ok  $text" } else { "  MAL $text"; $problems.Add($text) } }

$zip = @((Get-Command 7z -ErrorAction SilentlyContinue).Source, "$env:ProgramFiles/7-Zip/7z.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $zip) { throw "Hace falta 7-Zip para abrir los instaladores" }

# --- Que se busca. Se buscan rutas y no el nombre de usuario suelto: un nombre corto puede
# coincidir con una palabra del diccionario de contrasenas comunes que incluye zxcvbn.
$cargo = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$paths = @("$env:SystemDrive\Users\", "\Users\$env:USERNAME", "\$env:USERNAME\", $env:USERPROFILE, $root, $cargo, "\.cargo\registry", "\.rustup\toolchains")
$needles = $paths + ($paths | ForEach-Object { $_.Replace("\", "/") }) + ($paths | ForEach-Object { $_.Replace("\", "\\") })
if ($env:COMPUTERNAME.Length -ge 6) { $needles += $env:COMPUTERNAME }
foreach ($key in "user.name", "user.email") { $v = git config --global $key 2>$null; if ($v -and $v.Length -ge 6) { $needles += $v } }
$needles = $needles | Select-Object -Unique
$encoded = foreach ($n in $needles) { $n; $latin.GetString([Text.Encoding]::Unicode.GetBytes($n)) }

function Count-Leaks($file) {
    $text = $latin.GetString([IO.File]::ReadAllBytes($file)); $total = 0
    foreach ($n in $encoded) {
        $at = 0
        while (($at = $text.IndexOf($n, $at, [StringComparison]::OrdinalIgnoreCase)) -ge 0) { $total++; $at += $n.Length }
    }
    $total
}

# Control positivo: un detector que no detecta nada tambien daria cero.
$probe = New-TemporaryFile
[IO.File]::WriteAllBytes($probe, $latin.GetBytes("x") + [Text.Encoding]::Unicode.GetBytes("$env:USERPROFILE\a") + [Text.Encoding]::UTF8.GetBytes("$root/b"))
Assert ((Count-Leaks $probe) -ge 2) "el detector reconoce rutas en UTF-8 y UTF-16"
Remove-Item $probe

$sums = @{}
Get-Content "$Folder/SHA256SUMS.txt" | ForEach-Object { $hash, $name = $_ -split "  ", 2; $sums[$name] = $hash }
$artifacts = Get-ChildItem $Folder -File | Where-Object Name -Match "\.(exe|msi|zip)$"
Assert ($artifacts.Count -eq 3 -and $sums.Count -eq 3) "hay instalador NSIS, MSI y portable"

foreach ($a in $artifacts) {
    "`n$($a.Name) ({0:N1} MB)" -f ($a.Length / 1MB)
    Assert ($sums[$a.Name] -eq (Get-FileHash $a.FullName -Algorithm SHA256).Hash) "SHA-256 correcto"
    Assert ((Count-Leaks $a.FullName) -eq 0) "0 rutas locales en el propio archivo"
    $temp = Join-Path ([IO.Path]::GetTempPath()) "passgestor-check-$([guid]::NewGuid())"
    try {
        & $zip x $a.FullName "-o$temp" -y | Out-Null
        Assert ($LASTEXITCODE -eq 0) "se extrae sin errores"
        # El MSI guarda sus archivos en un .cab interno, que 7-Zip no abre por si solo.
        foreach ($cab in Get-ChildItem $temp -Recurse -File) {
            $stream = [IO.File]::OpenRead($cab.FullName); $head = [byte[]]::new(4); [void]$stream.Read($head, 0, 4); $stream.Close()
            if ($latin.GetString($head) -ne "MSCF") { continue }
            & $zip x $cab.FullName "-o$temp/cab" -y | Out-Null
            Assert ($LASTEXITCODE -eq 0) "se extrae tambien $($cab.Name)"
            Remove-Item $cab.FullName
        }
        # El MSI nombra sus archivos con identificadores internos.
        $files = Get-ChildItem $temp -Recurse -File
        # WebView2 es un binario firmado por Microsoft: no procede de esta compilacion.
        $own = $files | Where-Object { $_.Length -lt 60MB }
        $leaks = 0; foreach ($f in $own) { $n = Count-Leaks $f.FullName; if ($n) { "      $($f.Name): $n" }; $leaks += $n }
        Assert ($leaks -eq 0) "0 rutas locales en los $(@($own).Count) archivos que contiene"
        foreach ($f in $files | Where-Object { $_.Length -ge 60MB }) {
            $s = Get-AuthenticodeSignature $f.FullName
            Assert ($s.Status -eq "Valid" -and $s.SignerCertificate.Subject -match "O=Microsoft Corporation") "$($f.Name): firma valida de Microsoft"
        }
        $app = $own | Where-Object { $_.Length -gt 5MB -and $latin.GetString([IO.File]::ReadAllBytes($_.FullName), 0, 2) -eq "MZ" } | Select-Object -First 1
        Assert ($null -ne $app) "contiene la aplicacion"
        if (-not $app) { continue }
        $exe = Join-Path $temp "verificar.exe"; Copy-Item $app.FullName $exe
        $info = (Get-Item $exe).VersionInfo
        Assert ($info.ProductName -eq "PassGestor" -and $info.LegalCopyright -match "PassGestor contributors") "metadatos: $($info.ProductName) $($info.ProductVersion)"
        $body = $latin.GetString([IO.File]::ReadAllBytes($exe))
        Assert (-not $body.Contains("PASSGESTOR_E2E_FOLDER")) "sin el codigo de la prueba de extremo a extremo"
        Assert (-not ($body -match "\.pdb`0") -or $body -notmatch "[A-Z]:\\[^`0]{1,200}\.pdb") "sin ruta a simbolos de depuracion"
        $texts = $own | Where-Object { $_.Length -lt 2MB } | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
        Assert (($texts -match "MIT License") -and ($texts -match "victordargallo") -and ($texts -match "Bill Avery")) "incluye las licencias propia, de listas y de terceros"
    } finally { Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue }
}
if ($problems.Count) { "`n$($problems.Count) problemas"; exit 1 }
"`nArtefactos correctos: 0 rutas locales"
exit 0
