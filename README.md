# sysmon-parser

Extracts key fields from Sysmon Event ID 1 (Process Creation) events exported as XML.

## Fields extracted

`EventID`, `UtcTime`, `Image`, `CommandLine`, `User`, `IntegrityLevel`, `ParentImage`, `ParentCommandLine`, `Computer`, `Hashes`

## Install

```
pip install -e ".[dev]"
```

## Usage

```
sysmon-parser events.xml
sysmon-parser events.xml -o output.json
sysmon-parser events.xml --image-contains powershell --integrity High
```

Input is an XML export of Sysmon events (e.g. from `wevtutil epl Microsoft-Windows-Sysmon/Operational events.xml`
or `Get-WinEvent | ForEach-Object { $_.ToXml() }`). Non-Event-ID-1 events in the input are ignored. Output is a
single JSON object if exactly one Process Creation event matched, otherwise a JSON array.

### Filtering

- `--image-contains SUBSTR` — keep events whose `Image` contains this substring (case-insensitive)
- `--command-contains SUBSTR` — keep events whose `CommandLine` contains this substring (case-insensitive)
- `--user USER` — keep events whose `User` matches exactly (case-insensitive)
- `--integrity {Low,Medium,High,System}` — keep events whose `IntegrityLevel` matches exactly; repeat the
  flag to OR-match multiple levels (e.g. `--integrity High --integrity System`)

Different filter flags combine with AND; repeated `--integrity` values combine with OR.

## Tests

```
pytest
```
