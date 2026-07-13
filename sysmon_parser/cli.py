from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .parser import filter_events, parse_file


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Extract Sysmon Event ID 1 (Process Creation) fields from an XML export"
    )
    ap.add_argument("input", type=Path, help="Path to Sysmon XML export")
    ap.add_argument("-o", "--output", type=Path, help="Write JSON to this file instead of stdout")
    ap.add_argument("--image-contains", help="Only include events whose Image contains this substring")
    ap.add_argument("--command-contains", help="Only include events whose CommandLine contains this substring")
    ap.add_argument("--user", help="Only include events matching this User exactly")
    ap.add_argument(
        "--integrity",
        action="append",
        choices=["Low", "Medium", "High", "System"],
        help="Only include events matching this IntegrityLevel (repeatable to OR-match multiple)",
    )
    args = ap.parse_args(argv)

    events = parse_file(args.input)
    events = filter_events(
        events,
        image_contains=args.image_contains,
        command_contains=args.command_contains,
        user=args.user,
        integrity_levels=args.integrity,
    )
    result = events[0] if len(events) == 1 else events
    text = json.dumps(result, indent=2)

    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)

    return 0


if __name__ == "__main__":
    sys.exit(main())
