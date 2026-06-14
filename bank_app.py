import json
import os
from datetime import datetime, timedelta
from functools import wraps
from uuid import uuid4

from flask import Flask, g, make_response, redirect, render_template, render_template_string, request, url_for

from shared.helpers import (
    BLOCKLIST_PATH,
    CONFIG_PATH,
    append_event,
    ensure_storage,
    is_attack_payload,
    load_json,
    normalize_text,
    save_json,
)

app = Flask(__name__, static_folder="static", template_folder="templates")
ensure_storage()

USERS = {
    "admin": {
        "password": "password123",
        "role": "admin",
        "account_id": "1001",
        "balance": 24750.0,
    },
    "alice": {
        "password": "letmein",
        "role": "user",
        "account_id": "2001",
        "balance": 24750.0,
    },
    "bob": {
        "password": "qwerty",
        "role": "user",
        "account_id": "2002",
        "balance": 24750.0,
    },
}

RECENT_TRANSACTIONS = [
    {"date": "2026-06-13", "description": "Payroll Deposit", "amount": "+$8,500.00"},
    {"date": "2026-06-12", "description": "Coffee Shop", "amount": "-$7.20"},
    {"date": "2026-06-12", "description": "Mortgage Payment", "amount": "-$1,975.00"},
    {"date": "2026-06-11", "description": "Utility Bill", "amount": "-$142.58"},
    {"date": "2026-06-10", "description": "Refund Posted", "amount": "+$36.41"},
    {"date": "2026-06-10", "description": "Card Present Purchase", "amount": "-$68.19"},
    {"date": "2026-06-09", "description": "ACH Credit", "amount": "+$1,250.00"},
    {"date": "2026-06-09", "description": "ATM Withdrawal", "amount": "-$120.00"},
]

BRANCH_NOTICES = [
    "High traffic at the downtown branch lobby.",
    "Wire queue is processing normally.",
    "Mobile deposits are being verified in real time.",
    "New card tokenizations detected this hour.",
]

TELLER_ACTIVITY = [
    "Deposit posted",
    "Transfer initiated",
    "Card authorization approved",
    "Cash withdrawal completed",
    "Loan payment received",
    "Beneficiary added",
]

FAILED_LOGINS = {}
SESSION_COOKIE = "securibank_session"


def session_version() -> int:
    config = load_json(CONFIG_PATH, {})
    return int(config.get("session_version", 1))


def current_request_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "unknown"


def current_user():
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or "|" not in token:
        return None
    parts = token.split("|")
    if len(parts) != 4:
        return None
    username, role, version_text, session_id = parts
    if not username or not session_id:
        return None
    if not version_text.isdigit() or int(version_text) != session_version():
        return None
    user = USERS.get(username)
    if not user:
        return None
    return {
        "username": username,
        "role": role,
        "account_id": user["account_id"],
        "balance": user["balance"],
    }


def current_username_for_log():
    user = current_user()
    if user:
        return user["username"]
    if request.method == "POST":
        form_username = request.form.get("username")
        if form_username:
            return form_username
    return None


def build_branch_activity(username: str | None):
    now = datetime.utcnow()
    base_amounts = [124.50, 82.15, 413.20, 68.90, 950.00, 17.75]
    account_labels = ["CHK-1001", "CHK-2001", "CHK-2002", "SAV-3100"]
    activities = []
    for index in range(6):
        minute_offset = index * 6
        event_time = now - timedelta(minutes=minute_offset)
        action = TELLER_ACTIVITY[index % len(TELLER_ACTIVITY)]
        amount = base_amounts[index % len(base_amounts)]
        direction = "credit" if index % 2 == 0 else "debit"
        activities.append(
            {
                "time": event_time.strftime("%H:%M:%S"),
                "headline": action,
                "details": f"{account_labels[index % len(account_labels)]} {direction} ${amount:,.2f}",
                "severity": ["low", "low", "medium", "low", "medium", "low"][index],
            }
        )
    alerts = [
        "Debit card ending in 2218 was used for a contactless purchase 4 minutes ago.",
        "A new bill payment recipient was added from a trusted device.",
        "Two-factor verification completed successfully for a mobile login.",
    ]
    return {
        "username": username,
        "timestamp": now.isoformat(timespec="seconds"),
        "pending_transfers": 7,
        "branch_queue": 12,
        "card_swipes": 34,
        "notices": BRANCH_NOTICES,
        "activities": activities,
        "alerts": alerts,
    }


def raw_payload() -> str:
    parts = []
    query = request.query_string.decode("utf-8", "ignore")
    if query:
        parts.append(query)
    body = request.get_data(cache=True, as_text=True)
    if body:
        parts.append(body)
    if request.form:
        parts.append(json.dumps(request.form.to_dict(flat=True), ensure_ascii=False))
    if not parts:
        parts.append(request.path)
    return " | ".join(parts)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        g.current_user = user
        return view(*args, **kwargs)

    return wrapper


def is_blocked_ip(source_ip: str) -> bool:
    blocklist = load_json(BLOCKLIST_PATH, [])
    return source_ip in blocklist


def should_trigger_honeypot(source_ip: str) -> bool:
    config = load_json(CONFIG_PATH, {})
    if not config.get("honeypot_enabled"):
        return False
    if request.path in {"/admin", "/files"}:
        user = current_user()
        if not user or user.get("role") != "admin":
            return True
    if is_attack_payload(raw_payload()):
        return True
    return False


@app.after_request
def log_every_request(response):
    if request.endpoint == "static":
        return response
    append_event(
        "INFO",
        "LOW",
        current_request_ip(),
        request.headers.get("User-Agent", "unknown"),
        current_username_for_log(),
        raw_payload(),
        request.path,
        status=str(response.status_code),
    )
    return response


@app.before_request
def gatekeeper():
    if request.endpoint == "static":
        return None

    source_ip = current_request_ip()
    user_agent = request.headers.get("User-Agent", "unknown")
    payload = raw_payload()

    if is_blocked_ip(source_ip):
        event = append_event(
            "IP_BLOCKED",
            "HIGH",
            source_ip,
            user_agent,
            current_username_for_log(),
            payload,
            request.path,
        )
        return render_template("bank/blocked.html", ip=source_ip, event_id=event["id"]), 403

    config = load_json(CONFIG_PATH, {})
    if config.get("waf_enabled") and is_attack_payload(payload):
        append_event(
            "WAF_BLOCK",
            "HIGH",
            source_ip,
            user_agent,
            current_username_for_log(),
            payload,
            request.path,
        )
        return (
            render_template_string(
                """
                <!doctype html>
                <html>
                <head><title>WAF Blocked</title></head>
                <body style="font-family:Arial;background:#111;color:#fff;padding:40px;">
                <h1>WAF Blocked</h1>
                <p>Your request matched a blocked SQL or XSS pattern.</p>
                </body>
                </html>
                """
            ),
            400,
        )

    if should_trigger_honeypot(source_ip):
        append_event(
            "HONEYPOT_TRIGGERED",
            "MEDIUM",
            source_ip,
            user_agent,
            current_username_for_log(),
            payload,
            request.path,
        )
        return redirect(url_for("honeypot"))

    return None


@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("bank/login.html", error=None)

    source_ip = current_request_ip()
    user_agent = request.headers.get("User-Agent", "unknown")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    payload = json.dumps({"username": username, "password": password}, ensure_ascii=False)

    if is_attack_payload(payload):
        append_event("SQL_INJECTION", "HIGH", source_ip, user_agent, username, payload, request.path)

    user = USERS.get(username)
    if user and user["password"] == password:
        FAILED_LOGINS.pop(source_ip, None)
        token = f"{username}|{user['role']}|{session_version()}|{uuid4().hex}"
        response = make_response(redirect(url_for("dashboard")))
        response.set_cookie(SESSION_COOKIE, token, httponly=False, samesite="Lax")
        append_event("LOGIN_SUCCESS", "LOW", source_ip, user_agent, username, payload, request.path)
        return response

    attempts = FAILED_LOGINS.setdefault(source_ip, [])
    now = datetime.utcnow()
    recent_attempts = [stamp for stamp in attempts if (now - stamp).total_seconds() <= 60]
    recent_attempts.append(now)
    FAILED_LOGINS[source_ip] = recent_attempts
    append_event("LOGIN_FAILED", "MEDIUM", source_ip, user_agent, username, payload, request.path)
    if len(recent_attempts) >= 3:
        append_event("BRUTE_FORCE", "HIGH", source_ip, user_agent, username, payload, request.path)

    return render_template("bank/login.html", error="Invalid username or password."), 401


@app.route("/logout")
def logout():
    response = make_response(redirect(url_for("login")))
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.route("/dashboard")
@login_required
def dashboard():
    user = g.current_user
    requested_account_id = request.args.get("account_id", "").strip()
    account = user
    if requested_account_id:
        for username, details in USERS.items():
            if details["account_id"] == requested_account_id:
                account = {
                    "username": username,
                    "role": details["role"],
                    "account_id": details["account_id"],
                    "balance": details["balance"],
                }
                break
        if requested_account_id != user["account_id"]:
            append_event(
                "IDOR_ATTEMPT",
                "HIGH",
                current_request_ip(),
                request.headers.get("User-Agent", "unknown"),
                user["username"],
                requested_account_id,
                request.path,
            )
    return render_template(
        "bank/dashboard.html",
        current_user=user,
        account=account,
        transactions=RECENT_TRANSACTIONS,
        idor_warning=requested_account_id and requested_account_id != user["account_id"],
        branch_summary=build_branch_activity(user["username"]),
    )


@app.route("/api/bank/activity")
@login_required
def bank_activity():
    user = g.current_user
    return build_branch_activity(user["username"])


@app.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    user = g.current_user
    if request.method == "POST":
        to_account = request.form.get("to_account", "").strip()
        amount = request.form.get("amount", "").strip()
        note = request.form.get("note", "")
        payload = json.dumps({"to_account": to_account, "amount": amount, "note": note}, ensure_ascii=False)
        append_event(
            "TRANSFER",
            "INFO",
            current_request_ip(),
            request.headers.get("User-Agent", "unknown"),
            user["username"],
            payload,
            request.path,
        )
        if is_attack_payload(note):
            append_event(
                "XSS_ATTEMPT",
                "HIGH",
                current_request_ip(),
                request.headers.get("User-Agent", "unknown"),
                user["username"],
                note,
                request.path,
            )
        confirmation = {
            "to_account": to_account,
            "amount": amount,
            "note": note,
        }
        return render_template("bank/transfer.html", current_user=user, confirmation=confirmation)

    return render_template("bank/transfer.html", current_user=user, confirmation=None)


@app.route("/admin")
@login_required
def admin_panel():
    user = g.current_user
    if user.get("role") != "admin":
        append_event(
            "PRIVILEGE_ESCALATION_ATTEMPT",
            "HIGH",
            current_request_ip(),
            request.headers.get("User-Agent", "unknown"),
            user["username"],
            raw_payload(),
            request.path,
        )
        return (
            "<h1 style='font-family:Arial'>Forbidden</h1><p>You are not authorized to access this panel.</p>",
            403,
        )

    return render_template_string(
        """
        <!doctype html>
        <html>
        <head><title>Admin Panel</title></head>
        <body style="font-family:Arial;background:#f4f7fb;padding:40px;">
        <h1>SecuriBank Administrative Console</h1>
        <p>System health, user approvals, and security controls appear here.</p>
        </body>
        </html>
        """
    )


@app.route("/files")
def files():
    source_ip = current_request_ip()
    user_agent = request.headers.get("User-Agent", "unknown")
    requested_path = request.args.get("path", "/etc/hostname")
    append_event(
        "TRAVERSAL_ATTEMPT",
        "HIGH",
        source_ip,
        user_agent,
        current_username_for_log(),
        requested_path,
        request.path,
    )

    config = load_json(CONFIG_PATH, {})
    if config.get("waf_enabled"):
        return (
            render_template_string(
                """
                <!doctype html>
                <html>
                <head><title>Files</title></head>
                <body style="font-family:Arial;background:#fff;padding:40px;">
                <h1>File Access Disabled</h1>
                <p>The WAF blocked this file request.</p>
                </body>
                </html>
                """
            ),
            400,
        )

    candidate = requested_path.strip() or "/etc/hostname"
    if not os.path.isabs(candidate):
        candidate = os.path.join("/etc", candidate.lstrip("/"))
    resolved = os.path.abspath(candidate)
    if not resolved.startswith("/etc"):
        resolved = "/etc/hostname"

    try:
        with open(resolved, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read(2048)
    except OSError:
        content = "Unable to read the requested file."

    return render_template_string(
        """
        <!doctype html>
        <html>
        <head><title>Files</title></head>
        <body style="font-family:Arial;background:#fff;padding:40px;">
        <h1>Requested File</h1>
        <p><strong>Path:</strong> {{ path }}</p>
        <pre style="background:#f4f4f4;padding:20px;border-radius:12px;">{{ content }}</pre>
        </body>
        </html>
        """,
        path=resolved,
        content=content,
    )


@app.route("/honeypot", methods=["GET", "POST"])
def honeypot():
    append_event(
        "HONEYPOT_TRIGGERED",
        "MEDIUM",
        current_request_ip(),
        request.headers.get("User-Agent", "unknown"),
        current_username_for_log(),
        raw_payload(),
        request.path,
    )
    return render_template_string(
        """
        <!doctype html>
        <html>
        <head>
            <title>Admin Control Center</title>
            <style>
                body { font-family: Arial, sans-serif; background: linear-gradient(135deg, #0f172a, #1f2937); color: #e2e8f0; padding: 40px; }
                .panel { max-width: 900px; margin: 0 auto; background: rgba(15, 23, 42, 0.9); border: 1px solid rgba(34, 197, 94, 0.4); border-radius: 20px; padding: 32px; }
                .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-top: 24px; }
                .card { background: rgba(255,255,255,0.04); padding: 18px; border-radius: 14px; }
                button { background: #22c55e; color: #04111f; border: none; border-radius: 10px; padding: 12px 16px; font-weight: 700; cursor: pointer; }
            </style>
        </head>
        <body>
            <div class="panel">
                <h1>SecuriBank Admin Control Center</h1>
                <p>Live infrastructure overview and privileged maintenance actions.</p>
                <div class="grid">
                    <div class="card"><h3>Session Health</h3><p>All subsystems online.</p></div>
                    <div class="card"><h3>User Approvals</h3><p>Pending review queue: 0</p></div>
                    <div class="card"><h3>Incident Queue</h3><p>Monitoring elevated activity.</p></div>
                </div>
                <form method="post" style="margin-top:24px;">
                    <button type="submit">Refresh Control Snapshot</button>
                </form>
            </div>
        </body>
        </html>
        """
    )
