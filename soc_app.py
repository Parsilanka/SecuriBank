import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from flask import Flask, jsonify, redirect, render_template, request, url_for

from shared.helpers import (
    BLOCKLIST_PATH,
    CONFIG_PATH,
    EVENTS_PATH,
    LOCKED_ACCOUNTS_PATH,
    append_event,
    ensure_storage,
    load_json,
    normalize_text,
    read_events,
    reset_storage,
    save_json,
    update_event_by_id,
)

app = Flask(__name__, static_folder="static", template_folder="templates")
ensure_storage()

ALLOWED_STATUSES = {"INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}


def sorted_events(events):
    return sorted(events, key=lambda item: item.get("timestamp", ""), reverse=True)


def load_blocklist():
    blocklist = load_json(BLOCKLIST_PATH, [])
    return blocklist if isinstance(blocklist, list) else []


def load_locked_users():
    users = load_json(LOCKED_ACCOUNTS_PATH, [])
    return users if isinstance(users, list) else []


def load_config():
    config = load_json(CONFIG_PATH, {})
    if not isinstance(config, dict):
        config = {}
    return config


def event_matches_filters(event, severity_filter, type_filter):
    if severity_filter and event.get("severity", "").upper() != severity_filter.upper():
        return False
    if type_filter and event.get("type", "").upper() != type_filter.upper():
        return False
    return True


def compute_stats(events):
    now = datetime.utcnow()
    severity_counts = Counter()
    type_counts = Counter()
    ip_counts = Counter()
    username_counts = Counter()
    hourly_buckets = []

    for hour_offset in range(23, -1, -1):
        hour_start = now - timedelta(hours=hour_offset)
        hourly_buckets.append(
            {
                "hour": hour_start.replace(minute=0, second=0, microsecond=0).strftime("%H:00"),
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0,
                "total": 0,
            }
        )

    for event in events:
        severity = str(event.get("severity", "INFO")).upper()
        event_type = str(event.get("type", "INFO")).upper()
        severity_counts[severity] += 1
        type_counts[event_type] += 1
        source_ip = event.get("source_ip")
        username = event.get("username")
        if source_ip:
            ip_counts[source_ip] += 1
        if username:
            username_counts[username] += 1

        timestamp_text = event.get("timestamp")
        try:
            event_time = datetime.fromisoformat(timestamp_text)
        except (TypeError, ValueError):
            continue
        if now - event_time > timedelta(hours=24):
            continue
        slot = int((now - event_time).total_seconds() // 3600)
        if 0 <= slot <= 23:
            bucket = hourly_buckets[23 - slot]
            bucket[severity if severity in bucket else "INFO"] += 1
            bucket["total"] += 1

    active_incidents = sum(1 for event in events if event.get("status") in {"NEW", "INVESTIGATING"})

    return {
        "total_events": len(events),
        "critical_alerts": severity_counts["CRITICAL"],
        "blocked_ips": len(load_blocklist()),
        "active_incidents": active_incidents,
        "severity_counts": {key: severity_counts.get(key, 0) for key in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
        "type_counts": dict(type_counts),
        "events_per_hour": hourly_buckets,
        "top_attacking_ips": ip_counts.most_common(5),
        "top_targeted_usernames": username_counts.most_common(5),
        "config": load_config(),
    }


@app.route("/")
def dashboard():
    events = sorted_events(read_events())
    stats = compute_stats(events)
    return render_template(
        "soc/dashboard.html",
        stats=stats,
        events=events[:25],
        config=stats["config"],
    )


@app.route("/api/events")
def api_events():
    events = sorted_events(read_events())
    severity_filter = request.args.get("severity", "").strip()
    type_filter = request.args.get("type", "").strip()
    limit_text = request.args.get("limit", "50").strip()
    try:
        limit = max(1, min(int(limit_text), 500))
    except ValueError:
        limit = 50

    filtered = [event for event in events if event_matches_filters(event, severity_filter, type_filter)]
    return jsonify(filtered[:limit])


@app.route("/api/stats")
def api_stats():
    events = sorted_events(read_events())
    return jsonify(compute_stats(events))


@app.route("/alert/<event_id>")
def alert_detail(event_id):
    events = read_events()
    event = next((item for item in events if item.get("id") == event_id), None)
    if not event:
        return "Alert not found", 404
    return render_template("soc/alert_detail.html", event=event, statuses=sorted(ALLOWED_STATUSES))


@app.route("/alert/<event_id>/status", methods=["POST"])
def update_alert_status(event_id):
    new_status = request.form.get("status") or (request.get_json(silent=True) or {}).get("status")
    if new_status not in ALLOWED_STATUSES:
        return jsonify({"ok": False, "error": "Invalid status."}), 400

    def updater(event):
        event["status"] = new_status
        return event

    updated = update_event_by_id(event_id, updater)
    if not updated:
        return jsonify({"ok": False, "error": "Alert not found."}), 404
    return jsonify({"ok": True, "event": updated})


@app.route("/contain/block_ip", methods=["POST"])
def contain_block_ip():
    payload = request.get_json(silent=True) or request.form.to_dict(flat=True)
    ip = normalize_text(payload.get("ip", "")).strip()
    if not ip:
        return jsonify({"ok": False, "error": "IP is required."}), 400

    blocklist = load_blocklist()
    if ip not in blocklist:
        blocklist.append(ip)
        save_json(BLOCKLIST_PATH, blocklist)

    event = append_event("CONTAINMENT", "INFO", request.remote_addr or "localhost", request.headers.get("User-Agent", "unknown"), "SOC", json.dumps({"action": "block_ip", "ip": ip}), request.path)
    return jsonify({"ok": True, "message": f"Blocked IP {ip}", "event": event})


@app.route("/contain/lock_user", methods=["POST"])
def contain_lock_user():
    payload = request.get_json(silent=True) or request.form.to_dict(flat=True)
    username = normalize_text(payload.get("username", "")).strip()
    if not username:
        return jsonify({"ok": False, "error": "Username is required."}), 400

    locked = load_locked_users()
    if username not in locked:
        locked.append(username)
        save_json(LOCKED_ACCOUNTS_PATH, locked)

    event = append_event("CONTAINMENT", "INFO", request.remote_addr or "localhost", request.headers.get("User-Agent", "unknown"), "SOC", json.dumps({"action": "lock_user", "username": username}), request.path)
    return jsonify({"ok": True, "message": f"Locked user {username}", "event": event})


@app.route("/contain/clear_sessions", methods=["POST"])
def contain_clear_sessions():
    config = load_config()
    config["session_version"] = int(config.get("session_version", 1)) + 1
    save_json(CONFIG_PATH, config)
    event = append_event("CONTAINMENT", "INFO", request.remote_addr or "localhost", request.headers.get("User-Agent", "unknown"), "SOC", json.dumps({"action": "clear_sessions"}), request.path)
    return jsonify({"ok": True, "message": "All bank sessions invalidated.", "event": event})


@app.route("/contain/toggle_waf", methods=["POST"])
def contain_toggle_waf():
    config = load_config()
    config["waf_enabled"] = not bool(config.get("waf_enabled"))
    save_json(CONFIG_PATH, config)
    event = append_event("CONTAINMENT", "INFO", request.remote_addr or "localhost", request.headers.get("User-Agent", "unknown"), "SOC", json.dumps({"action": "toggle_waf", "enabled": config["waf_enabled"]}), request.path)
    return jsonify({"ok": True, "enabled": config["waf_enabled"], "event": event})


@app.route("/contain/toggle_honeypot", methods=["POST"])
def contain_toggle_honeypot():
    config = load_config()
    config["honeypot_enabled"] = not bool(config.get("honeypot_enabled"))
    save_json(CONFIG_PATH, config)
    event = append_event("CONTAINMENT", "INFO", request.remote_addr or "localhost", request.headers.get("User-Agent", "unknown"), "SOC", json.dumps({"action": "toggle_honeypot", "enabled": config["honeypot_enabled"]}), request.path)
    return jsonify({"ok": True, "enabled": config["honeypot_enabled"], "event": event})


@app.route("/reset")
def reset():
    reset_storage()
    return redirect(url_for("dashboard"))
