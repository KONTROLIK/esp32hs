[CmdletBinding()]
param(
  [ValidateSet('c3', 'c6')][string]$Chip = 'c3',
  [string]$ArduinoCli = '',
  [string]$ConfigFile = '',
  [string]$BuildPath = ''
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Find-ArduinoCli {
  $cmd = Get-Command 'arduino-cli' -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $candidates = @()
  if ($env:ProgramFiles) {
    $candidates += (Join-Path $env:ProgramFiles 'Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe')
  }
  if (${env:ProgramFiles(x86)}) {
    $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe')
  }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath $c)) { return $c }
  }
  return ''
}

if (-not $ArduinoCli) { $ArduinoCli = Find-ArduinoCli }
if (-not $ArduinoCli -or -not (Test-Path -LiteralPath $ArduinoCli)) {
  throw 'arduino-cli не найден. Укажи путь: .\build.ps1 -Chip c6 -ArduinoCli "C:\...\arduino-cli.exe"'
}

if (-not $ConfigFile) {
  $configCandidates = @()
  if ($env:ARDUINO_CLI_CONFIG) { $configCandidates += $env:ARDUINO_CLI_CONFIG }
  if ($env:PUBLIC) { $configCandidates += (Join-Path $env:PUBLIC 'arduino-cli.yaml') }
  foreach ($c in $configCandidates) {
    if (Test-Path -LiteralPath $c) { $ConfigFile = $c; break }
  }
}

if ($Chip -eq 'c3') {
  $fqbn = 'esp32:esp32:esp32c3:CDCOnBoot=cdc,PartitionScheme=no_ota,FlashSize=4M'
} else {
  $fqbn = 'esp32:esp32:esp32c6:CDCOnBoot=cdc,PartitionScheme=no_ota,FlashSize=4M'
}

if (-not $BuildPath) {
  # ASCII build path: arduino-cli breaks on non-ASCII --output-dir/temp paths.
  $base = if ($env:PUBLIC) { $env:PUBLIC } else { [IO.Path]::GetTempPath() }
  $BuildPath = Join-Path $base ('esp32hs-build\' + $Chip)
}

$cliArgs = @('compile')
if ($ConfigFile) { $cliArgs += @('--config-file', $ConfigFile) }
$cliArgs += @(
  '--fqbn', $fqbn,
  '--build-property', 'compiler.c.elf.extra_flags=-Wl,-z,muldefs',
  '--build-path', $BuildPath,
  $root
)

Write-Host "Сборка esp32hs для $Chip ($fqbn)..."
& $ArduinoCli @cliArgs
if ($LASTEXITCODE -ne 0) { throw "Сборка не удалась (exit $LASTEXITCODE)" }

$fwDir = Join-Path $root ('firmware\' + $Chip)
New-Item -ItemType Directory -Force -Path $fwDir | Out-Null
$appOut = Join-Path $fwDir 'esp32hs.bin'
$fullOut = Join-Path $fwDir 'esp32hs-full.bin'
Copy-Item -LiteralPath (Join-Path $BuildPath 'esp32hs.ino.bin') -Destination $appOut -Force
Copy-Item -LiteralPath (Join-Path $BuildPath 'esp32hs.ino.merged.bin') -Destination $fullOut -Force

$appSize = (Get-Item -LiteralPath $appOut).Length
$fullSize = (Get-Item -LiteralPath $fullOut).Length
Write-Host ("Готово: {0} ({1} байт)" -f $appOut, $appSize)
Write-Host ("        {0} ({1} байт)" -f $fullOut, $fullSize)
