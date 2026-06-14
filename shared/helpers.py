import json
import os
import re
import threading
from datetime import datetime
from uuid import uuid4

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHARED_DIR = os.path.join(BASE_DIR, "shared")
EVENTS_PATH = os.path.join(SHARED_DIR, "events.json")
BLOCKLIST_PATH = os.path.join(SHARED_DIR, "blocklist.json")
LOCKED_ACCOUNTS_PATH = os.path.join(SHARED_DIR, "locked_accounts.json")
CONFIG_PATH = os.path.join(SHARED_DIR, "config.json")
FILE_LOCK = threading.RLock()

DEFAULT_CONFIG = {
    "waf_enabled": False,
    "honeypot_enabled": False,
    "session_version": 1,
}

ATTACK_PATTERN = re.compile(
    r"(?is)(<\s*script|javascript:|onerror\s*=|onload\s*=|union\s+select|select\s+.*from|drop\s+table|insert\s+into|update\s+.*set|delete\s+from|or\s+1=1|--|/\*|\*/)"
)


def current_timestamp() -> str:
    return datetime.utcnow().isoformat(timespec="seconds")


def load_json(path: str, default):
    with FILE_LOCK:
        if not os.path.exists(path):
            return default
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (json.JSONDecodeError, OSError):
            return default
    return data


def save_json(path: str, data) -> None:
    with FILE_LOCK:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)


def ensure_storage() -> dict:
    os.makedirs(SHARED_DIR, exist_ok=True)
    if not os.path.exists(EVENTS_PATH):
        save_json(EVENTS_PATH, [])
    if not os.path.exists(BLOCKLIST_PATH):
        save_json(BLOCKLIST_PATH, [])
    if not os.path.exists(LOCKED_ACCOUNTS_PATH):
        save_json(LOCKED_ACCOUNTS_PATH, [])
    if not os.path.exists(CONFIG_PATH):
        save_json(CONFIG_PATH, DEFAULT_CONFIG.copy())

    config = load_json(CONFIG_PATH, DEFAULT_CONFIG.copy())
    if not isinstance(config, dict):
        config = DEFAULT_CONFIG.copy()
    merged = DEFAULT_CONFIG.copy()
    merged.update(config)
    save_json(CONFIG_PATH, merged)
    return merged


def reset_storage() -> None:
    save_json(EVENTS_PATH, [])
    save_json(BLOCKLIST_PATH, [])
    save_json(LOCKED_ACCOUNTS_PATH, [])
    save_json(CONFIG_PATH, DEFAULT_CONFIG.copy())


def read_events() -> list:
    events = load_json(EVENTS_PATH, [])
    return events if isinstance(events, list) else []


def write_events(events: list) -> None:
    save_json(EVENTS_PATH, events)


def append_event(event_type: str, severity: str, source_ip: str, user_agent: str, username, payload: str, url: str, status: str = "NEW") -> dict:
    event = {
        "id": uuid4().hex,
        "timestamp": current_timestamp(),
        "type": event_type,
        "severity": severity,
        "source_ip": source_ip or "unknown",
        "user_agent": user_agent or "unknown",
        "username": username if username not in ("", None) else None,
        "payload": payload if payload is not None else "",
        "url": url,
        "status": status,
    }
    with FILE_LOCK:
        events = read_events()
        events.append(event)
        write_events(events)
    return event


def update_event_by_id(event_id: str, updater):
    with FILE_LOCK:
        events = read_events()
        updated_event = None
        for index, event in enumerate(events):
            if event.get("id") == event_id:
                updated_event = updater(event)
                events[index] = updated_event
                break
        if updated_event is not None:
            write_events(events)
        return updated_event


def is_attack_payload(text: str) -> bool:
    return bool(ATTACK_PATTERN.search(text or ""))


def normalize_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)
