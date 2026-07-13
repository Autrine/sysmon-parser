from pathlib import Path

from sysmon_parser.parser import filter_events, parse_file, parse_string

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_single_event_extracts_all_fields():
    events = parse_file(FIXTURES / "single_event.xml")

    assert len(events) == 1
    assert events[0] == {
        "EventID": 1,
        "UtcTime": "2026-07-13 09:15:32.111",
        "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": r"NT AUTHORITY\SYSTEM",
        "IntegrityLevel": "System",
        "ParentImage": r"C:\Windows\explorer.exe",
        "ParentCommandLine": r"C:\Windows\Explorer.EXE",
        "Computer": "WORKSTATION1.corp.local",
        "Hashes": "MD5=1234567890ABCDEF1234567890ABCDEF,SHA256=ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF12345678",
    }


def test_parse_multiple_root_less_events_filters_non_process_creation():
    # This fixture has no single wrapping root, matching wevtutil-style
    # exports, and mixes in a non-EventID-1 event that must be dropped.
    events = parse_file(FIXTURES / "multiple_events.xml")

    assert len(events) == 2
    assert [e["Computer"] for e in events] == ["HOST-A.corp.local", "HOST-B.corp.local"]
    assert all(e["EventID"] == 1 for e in events)


def test_parse_empty_events_returns_empty_list():
    assert parse_string("<Events></Events>") == []


def test_filter_events_no_filters_returns_all():
    events = parse_file(FIXTURES / "multiple_events.xml")
    assert filter_events(events) == events


def test_filter_events_by_image_substring_case_insensitive():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, image_contains="WHOAMI")
    assert [e["Image"] for e in filtered] == [r"C:\Windows\System32\whoami.exe"]


def test_filter_events_by_user_exact_case_insensitive():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, user=r"corp\asmith")
    assert [e["User"] for e in filtered] == [r"CORP\asmith"]


def test_filter_events_by_command_substring_case_insensitive():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, command_contains="USER")
    assert [e["CommandLine"] for e in filtered] == ["net.exe user"]


def test_filter_events_by_integrity_level():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, integrity_levels=["High"])
    assert [e["IntegrityLevel"] for e in filtered] == ["High"]


def test_filter_events_by_multiple_integrity_levels_uses_or():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, integrity_levels=["Medium", "High"])
    assert [e["IntegrityLevel"] for e in filtered] == ["Medium", "High"]


def test_filter_events_combined_filters_use_and():
    events = parse_file(FIXTURES / "multiple_events.xml")
    filtered = filter_events(events, image_contains="net.exe", integrity_levels=["Medium"])
    assert filtered == []


def test_filter_events_no_matches_returns_empty_list():
    events = parse_file(FIXTURES / "multiple_events.xml")
    assert filter_events(events, user="nonexistent") == []
