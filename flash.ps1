[CmdletBinding()]
param(
  [ValidateSet('c3', 'c6', 's3', 'c5')][string]$Chip = 'c3',
  [Parameter(Mandatory = $true)][string]$Port,
  [switch]$Full,
  [string]$Esptool = '',
  [string]$ConfigFile = ''
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Find-ConfigFile([string]$explicit) {
  if ($explicit) { return $explicit }
  $candidates = @()
  if ($env:ARDUINO_CLI_CONFIG) { $candidates += $env:ARDUINO_CLI_CONFIG }
  if ($env:PUBLIC) { $candidates += (Join-Path $env:PUBLIC 'arduino-cli.yaml') }
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c) { return $c }
  }
  return ''
}

function Find-Esptool([string]$explicit, [string]$config) {
  if ($explicit) { return $explicit }
  if ($env:ESPTOOL) { return $env:ESPTOOL }
  foreach ($name in @('esptool.exe', 'esptool')) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
  }
  $dataDir = ''
  if ($config -and (Test-Path -LiteralPath $config)) {
    foreach ($line in Get-Content -LiteralPath $config) {
      if ($line -match '^\s*data:\s*"?([^"#]+)"?\s*$') { $dataDir = $matches[1].Trim(); break }
    }
  }
  if (-not $dataDir -and $env:LOCALAPPDATA) { $dataDir = Join-Path $env:LOCALAPPDATA 'Arduino15' }
  if ($dataDir) {
    $pkg = Join-Path $dataDir 'packages\esp32\tools\esptool_py'
    if (Test-Path -LiteralPath $pkg) {
      $exe = Get-ChildItem -LiteralPath $pkg -Recurse -Filter 'esptool.exe' -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
      if ($exe) { return $exe.FullName }
    }
  }
  return ''
}

$config = Find-ConfigFile $ConfigFile
if (-not $Esptool) { $Esptool = Find-Esptool '' $config }
if (-not $Esptool -or -not (Test-Path -LiteralPath $Esptool)) {
  throw 'esptool.exe не найден. Укажи путь: .\flash.ps1 -Chip c6 -Port COM5 -Esptool "C:\...\esptool.exe"'
}

$fwName = if ($Full) { 'esp32hs-full.bin' } else { 'esp32hs.bin' }
$fwPath = Join-Path $root ('firmware\' + $Chip + '\' + $fwName)
if (-not (Test-Path -LiteralPath $fwPath)) {
  throw "Нет файла $fwPath. Сначала собери прошивку: .\build.ps1 -Chip $Chip"
}

if ($Full) {
  $addr = '0x0'
  Write-Host 'Полная прошивка (merged, 0x0): стирает сохранённые pcap на LittleFS.'
} else {
  $addr = '0x10000'
  Write-Host 'Обновление приложения (0x10000): файлы pcap на LittleFS сохраняются.'
}

Write-Host ("Прошивка {0} -> {1} ({2})..." -f $fwPath, $Port, $addr)
& $Esptool --chip ('esp32' + $Chip) -p $Port -b 921600 write-flash $addr $fwPath
if ($LASTEXITCODE -ne 0) { throw "esptool завершился с ошибкой (exit $LASTEXITCODE)" }
