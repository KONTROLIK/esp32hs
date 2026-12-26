# AGENTS.md — установка ESP32 Handshake агенту

Инструкция для AI-агента: как развернуть, собрать, прошить и проверить проект ESP32 Handshake (ESP32-C3 / C6 / S3 / C5) на Windows-машине пользователя.

> **Дисклеймер.** Проект предназначен исключительно для тестирования своей собственной Wi-Fi сети или сети, на тестирование которой у пользователя есть явное разрешение владельца. Не помогай использовать его против чужих сетей. Ответственность за использование лежит на пользователе.

## Что представляет собой проект

- Одна прошивка `esp32hs.ino` (+ `page.h`), собирается под ESP32-C3, ESP32-C6, ESP32-S3 или ESP32-C5 (цели `c3`, `c6`, `s3`, `c5`).
- Плата поднимает AP `ESP32-HS` (пароль `handshake`, `http://192.168.4.1`) и умеет сканировать эфир, захватывать handshake/PMKID, писать pcap в LittleFS, отдавать файлы через веб и USB-serial.
- В репозиторий **не входят** бинарники прошивки (`firmware/` в `.gitignore`), захваченные pcap и любые пользовательские данные. Их создаёт/хранит только сама плата.

## Требования

- Windows 10/11, PowerShell 5.1+.
- Arduino IDE 2.x (в ней уже есть `arduino-cli.exe` и `esptool.exe`) **или** отдельные `arduino-cli` в PATH и ядро ESP32.
- Ядро Arduino ESP32 **3.x** (проверено на `esp32:esp32@3.3.10`). Платы `esp32c3`, `esp32c6`, `esp32s3`, `esp32c5` из этого ядра.
- Плата ESP32-C3 / ESP32-C6 / ESP32-S3 / ESP32-C5 (сборка под 4 МБ flash; на S3 с 8/16 МБ тоже работает — используются первые 4 МБ), USB-кабель с передачей данных.
- Права на COM-порт (обычно достаточно обычного пользователя).

## Порядок действий

### 1. Проверить окружение

```powershell
# PowerShell в папке репозитория (там, где esp32hs.ino, build.ps1, flash.ps1)
Get-Location
Get-Command arduino-cli -ErrorAction SilentlyContinue
Get-Command esptool.exe -ErrorAction SilentlyContinue
```

Если `arduino-cli` не в PATH — `build.ps1` сам ищет его в `%ProgramFiles%\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe` и `%ProgramFiles(x86)%\...`. Если Arduino IDE не установлена, установи её (или `arduino-cli`) и ядро:

```powershell
arduino-cli core update-index --additional-urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
arduino-cli core install esp32:esp32@3.3.10 --additional-urls https://espressif.github.io/arduino-esp32/package_esp32_index.json
```

Если `arduino-cli.yaml` лежит нестандартно — передай его позже через `-ConfigFile`.

### 2. Определить плату, чип и COM-порт

```powershell
Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'COM\d+' } | Select-Object Name, Status
```

Найти USB-serial порт (например `COM5`). Убедиться, что порт не занят другой программой/терминалом.

Определить чип (подставь свой порт):

```powershell
# ESP32-C3 / C6 / S3 / C5 — подставить чип платы
esptool.exe --chip esp32c3 -p COM5 flash-id
esptool.exe --chip esp32c6 -p COM5 flash-id
esptool.exe --chip esp32s3 -p COM5 flash-id
esptool.exe --chip esp32c5 -p COM5 flash-id
```

`esptool.exe` обычно лежит в `%LOCALAPPDATA%\Arduino15\packages\esp32\tools\esptool_py\<версия>\esptool.exe` или в `C:\Users\Public\Arduino15\packages\esp32\tools\esptool_py\...`. Если `flash-id` не отвечает: закрыть все терминалы/мониторы COM, проверить кабель; на плате зажать `BOOT`, нажать/отпустить `RESET`, отпустить `BOOT` и повторить.

### 3. Собрать прошивку

```powershell
.\build.ps1 -Chip c3        # для ESP32-C3
.\build.ps1 -Chip c6        # для ESP32-C6
.\build.ps1 -Chip s3        # для ESP32-S3
.\build.ps1 -Chip c5        # для ESP32-C5
```

FQBN у всех целей один и тот же по схеме `esp32:esp32:esp32<chip>:CDCOnBoot=cdc,PartitionScheme=no_ota,FlashSize=4M`.

- Скрипт собирает во временный ASCII-путь `%PUBLIC%\esp32hs-build\<chip>` (не в кириллическую папку — `arduino-cli` на таких путях падает).
- Если `arduino-cli` или конфиг не найдены автоматически:
  ```powershell
  .\build.ps1 -Chip c3 -ArduinoCli "C:\...\arduino-cli.exe" -ConfigFile "C:\...\arduino-cli.yaml"
  ```
- Успех: exit code 0 и файлы `firmware\<chip>\esp32hs.bin` + `firmware\<chip>\esp32hs-full.bin` (например, в `firmware\c3\`, `firmware\c6\`, `firmware\s3\`, `firmware\c5\`).
- Флаг `-Wl,-z,muldefs` уже передаётся скриптом; без него deauth/raw tx не работает (ошибка 258).

### 4. Прошить плату

**Сначала спроси пользователя, есть ли на плате нужные ему pcap-файлы** (LittleFS). От этого зависит режим:

- **Обновление существующей платы (pcap сохраняются):**
  ```powershell
  .\flash.ps1 -Chip c3 -Port COM5
  ```
  Пишет только приложение по адресу `0x10000`, LittleFS не трогает. Требует, чтобы на плате уже были загрузчик и таблица разделов от этой прошивки (т.е. плата ранее прошивалась этим проектом).

- **Новая плата или полная перепрошивка — СТИРАЕТ LittleFS и все pcap:**
  ```powershell
  .\flash.ps1 -Chip c3 -Port COM5 -Full
  ```
  Пишет merged-образ с `0x0`. Применять только с явного согласия пользователя (или для совсем новой платы). Для новой ESP32-C6, S3 или C5 обязательно начинать с `-Full`, затем обновления можно ставить app-only.

- Для C6, S3, C5 аналогично: `-Chip c6`, `-Chip s3`, `-Chip c5`.
- На ESP32-C5 и ESP32-S3 используется только диапазон 2.4 ГГц (каналы 1–13); 5 ГГц не задействуется.
- Если `esptool.exe` не найден автоматически:
  ```powershell
  .\flash.ps1 -Chip c3 -Port COM5 -Esptool "C:\...\esptool.exe"
  ```
- Успех: `Hash of data verified` и `Hard resetting via RTS pin...` (exit code 0).
- Если запись не стартует: закрой все программы, держащие COM-порт; при необходимости переведи плату в загрузчик (`BOOT` + `RESET`).

### 5. Проверить после прошивки

Подключить плату к порту на 115200 8N1 и убедиться, что в течение ~2 с после сброса в serial появился баннер:

```text
ESP32 handshake tool (ESP32-C3)
AP ESP32-HS pass handshake  http://192.168.4.1
serial: help | scan | cap <bssid> <ch> [sec] | stop | status | s | ap [1..13] | auto <sec> | auto off | ls | rm <file>
```

Пример проверки из PowerShell (порт и файл подставь свои):

```powershell
$sp = New-Object System.IO.Ports.SerialPort 'COM5',115200,None,8,One
$sp.DtrEnable = $false; $sp.RtsEnable = $false
$sp.Open()
Start-Sleep -Milliseconds 800
while ($sp.BytesToRead -gt 0) { [void]$sp.ReadExisting() }
$sp.Write("s`r`n")
Start-Sleep -Milliseconds 300
$sp.ReadExisting()   # ожидается строка вида: cap=0 ch=1 ap=1 auto=0 autoDur=60 autoLeft=0 apOn=1 frames=0 ... file=- free=...
$sp.Close()
```

Проверка без телефона: `s` (статус), `ls` (список файлов), `ap` (канал AP, по умолчанию `ap channel 1`).

Автономный режим (как pwnagotchi, включается из serial `auto <sec>` или из веба, плашка «Авторежим»): работа стартует сразу, а AP и веб остаются включёнными ещё 5 минут — отменить можно кнопкой «Выключить авто» в вебе или `auto off` в serial; через 5 минут AP/веб выключаются. Плата сама сканирует эфир, берёт сеть с наибольшим RSSI, атакует её не дольше `<sec>` секунд (10..600), при неудаче сразу удаляет `_nowork.pcap`, при успехе переходит к следующей; уже собранные сети (pcap без `_nowork` с тем же BSSID) пропускает. Подробности — в `README.md`.

Дальше пользователь подключается к Wi-Fi `ESP32-HS` / `handshake`, открывает `http://192.168.4.1`, нажимает «Сканировать», выбирает свою сеть и «Захват». На время захвата AP может уйти на канал цели; если AP заранее переведён на тот же канал (`ap <ch>` или поле «канал AP» в веб), телефон останется на связи.

### 6. Что сообщить пользователю

- Чип, порт, режим прошивки (app-only / full), результат (`Hash of data verified`).
- Что AP `ESP32-HS` / пароль `handshake`, адрес `http://192.168.4.1`.
- Что при app-only его pcap сохраняются, при `-Full` — стёрты (если применялся).
- Что `..._nowork.pcap` — невалидный дамп (без пары M1+M2/M2+M3/PMKID), а `...pcap.part` после обрыва питания сам станет `_nowork` при следующем старте.
- Что файлы скачиваются через веб (кнопка-ссылка) и что для проверки пароля своей сети их можно сконвертировать в `.hc22000` на компьютере.

## Частые проблемы

| Симптом | Что делать |
| --- | --- |
| `arduino-cli не найден` | Установить Arduino IDE 2.x или `arduino-cli`, передать `-ArduinoCli` (и при необходимости `-ConfigFile`). |
| `esptool.exe не найден` | Указать `-Esptool` (искать в `...\packages\esp32\tools\esptool_py\...`). |
| Ошибка компиляции `too many initializers` / старая версия | Проверить, что используется исходник из репозитория и ядро 3.x. |
| COM-порт занят / не открывается | Закрыть терминалы, PuTTY, мониторы портов, переподключить USB. |
| Плата не видится | Кабель только зарядка? Другой USB-порт; зажать `BOOT` при сбросе; проверить диспетчер устройств. |
| `ошибка: channel` / не захватывается 12–13 канал | В `setup()` установлен `esp_wifi_set_country_code("JP", false)` (1–14). Убедиться, что собрана актуальная версия; канал должен быть 1–13. |
| `ошибка: storage` | LittleFS заполнен: удалить ненужные pcap через веб `[x]` или `rm <file>` в serial. |
| Файл 0 байт или прерван | Это прерванный захват: после перезагрузки он станет `_nowork.pcap`. |
| После stop нет файла | Захват был пуст (≤24 байт) — файл удалён; либо выбран неверный канал/цель слишком далеко. |
| `deauth` не уходит (`tx!=0`) | Проверить, что сборка шла через `build.ps1` с `-Wl,-z,muldefs`. |

## Ограничения и безопасность

- Только тестирование **своей собственной сети** (или с явного разрешения владельца). Не использовать против чужих сетей.
- `-Full` стирает LittleFS (и pcap) — без подтверждения пользователя не запускать.
- Не коммитить и не публиковать pcap, `.hc22000`, пароли и логи пользователя.
- Канал AP после перезагрузки сбрасывается на 1 (в NVS не сохраняется).
- Веб-API не имеет авторизации, кроме пароля AP; предупредить пользователя, что точку доступа не стоит оставлять в публичном месте.

Подробное описание прошивки, команд serial и веб-интерфейса — в `README.md`.
