from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional


def _load_root(text: str) -> ET.Element:
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        # wevtutil exports concatenate top-level <Event> elements with no
        # single wrapping root, which is invalid XML on its own.
        return ET.fromstring(f"<Events>{text}</Events>")


def _extract_event(event_elem: ET.Element) -> Optional[dict]:
    system = event_elem.find("{*}System")
    if system is None:
        return None

    event_id_elem = system.find("{*}EventID")
    if event_id_elem is None or event_id_elem.text != "1":
        return None

    computer_elem = system.find("{*}Computer")
    computer = computer_elem.text if computer_elem is not None else None

    data = {}
    event_data = event_elem.find("{*}EventData")
    if event_data is not None:
        for item in event_data.findall("{*}Data"):
            name = item.get("Name")
            if name:
                data[name] = item.text

    return {
        "EventID": 1,
        "UtcTime": data.get("UtcTime"),
        "Image": data.get("Image"),
        "CommandLine": data.get("CommandLine"),
        "User": data.get("User"),
        "IntegrityLevel": data.get("IntegrityLevel"),
        "ParentImage": data.get("ParentImage"),
        "ParentCommandLine": data.get("ParentCommandLine"),
        "Computer": computer,
        "Hashes": data.get("Hashes"),
    }


def _iter_event_elements(root: ET.Element):
    # Element.iter() only matches literal tags, not the "{*}" wildcard, so
    # walk explicitly: root is itself the Event for single-event exports,
    # otherwise Event elements are direct children of the Events root.
    local_tag = root.tag.rpartition("}")[2]
    if local_tag == "Event":
        yield root
    else:
        yield from root.findall("{*}Event")


def parse_string(text: str) -> list[dict]:
    root = _load_root(text)
    events = []
    for event_elem in _iter_event_elements(root):
        record = _extract_event(event_elem)
        if record is not None:
            events.append(record)
    return events


def parse_file(path) -> list[dict]:
    # Reads the whole file into memory and builds a full ElementTree before
    # extracting anything. Fine for typical exports, but for very large XML
    # files this should switch to streaming (e.g. iterparse) instead.
    return parse_string(Path(path).read_text(encoding="utf-8"))


def filter_events(
    events: list[dict],
    image_contains: Optional[str] = None,
    command_contains: Optional[str] = None,
    user: Optional[str] = None,
    integrity_levels: Optional[list[str]] = None,
) -> list[dict]:
    allowed_levels = {level.lower() for level in integrity_levels} if integrity_levels else None

    def matches(event: dict) -> bool:
        if image_contains and image_contains.lower() not in (event.get("Image") or "").lower():
            return False
        if command_contains and command_contains.lower() not in (event.get("CommandLine") or "").lower():
            return False
        if user and user.lower() != (event.get("User") or "").lower():
            return False
        if allowed_levels and (event.get("IntegrityLevel") or "").lower() not in allowed_levels:
            return False
        return True

    return [event for event in events if matches(event)]
