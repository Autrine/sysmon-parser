# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A small Python CLI that extracts key fields from Sysmon Event ID 1 (Process Creation) events out of XML
exports (e.g. from `wevtutil epl` or `Get-WinEvent | ForEach-Object { $_.ToXml() }`), and emits JSON.

## Commands

```
pip install -e ".[dev]"          # install package + pytest in editable mode
pytest                           # run all tests
pytest tests/test_parser.py::test_parse_single_event_extracts_all_fields   # run a single test
sysmon-parser <input.xml> [-o output.json]   # run the CLI (installed console script)
python -m sysmon_parser.cli <input.xml>      # equivalent, without installing the console script
```

## Architecture

- `sysmon_parser/parser.py` — all parsing logic. `parse_file`/`parse_string` load XML and return a list of
  dicts, one per matched Event ID 1 element. `filter_events` is a separate, pure `list[dict] -> list[dict]`
  step (`Image` substring, `CommandLine` substring, exact `User`, `IntegrityLevel` — all case-insensitive)
  that operates on already-extracted events rather than the XML tree, so filtering stays independent of and
  testable apart from extraction. Different filter kinds combine with AND; `integrity_levels` takes a list
  and OR-matches within itself (e.g. High or System).
- `sysmon_parser/cli.py` and the standalone `parser.py` at the repo root are two separate, nearly-identical
  argparse wrappers around `parser.py`/`filter_events` — the former is the installed `sysmon-parser` console
  script (adds `-o`/`--output`), the latter is a dependency-free script runnable via `python parser.py` from
  the repo root without installing the package. Both convert the (optionally filtered) event list to JSON,
  emitting a single object when exactly one event matched and a JSON array otherwise. Keep flags in sync
  between the two when adding CLI options.
- Sysmon XML exports are inconsistent about root elements: `Get-WinEvent`-style dumps wrap events in a
  single `<Events>` root, while `wevtutil`-style dumps concatenate top-level `<Event>` elements with no
  common root (which is invalid XML on its own). `_load_root` in `parser.py` handles both by falling back
  to wrapping the raw text in a synthetic `<Events>` root when the initial parse fails.
- Every `<Event>` element declares its own default namespace
  (`http://schemas.microsoft.com/win/2004/08/events/event`). Element lookups use ElementTree's `{*}tag`
  wildcard (`find`/`findall`) to match regardless of namespace. Note that `Element.iter()` does **not**
  support the `{*}` wildcard — only `find`/`findall`/`iterfind` do — which is why `_iter_event_elements`
  walks the tree explicitly instead of using `.iter()`.
- Non-Event-ID-1 events present in the input are silently dropped; only `System/EventID == "1"` elements
  are extracted.
- Test fixtures in `tests/fixtures/` intentionally cover both root shapes above: `single_event.xml` (bare
  root-less `<Event>`) and `multiple_events.xml` (concatenated root-less `<Event>` elements mixing Event ID
  1 and a non-1 event, to exercise both the fallback-root parsing path and the ID filter).
