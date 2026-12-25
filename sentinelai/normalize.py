"""Convert common log formats into SentinelAI's event shape.

Supported: SentinelAI/Campus Connect JSON lines, other JSON (lines, array, or {"Records": [...]}),
AWS CloudTrail, Windows logon events exported as JSON/CSV, CSV with a header row,
Apache/Nginx access logs, and Linux SSH auth logs.
"""
import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

# first matching name wins; matching ignores case, "_", "-" and spaces
FIELDS = {
    "time": ("eventTime", "timestamp", "@timestamp", "time", "datetime", "date", "created_at", "TimeCreated", "ts"),
    "event": ("eventName", "event", "event_type", "action", "activity", "operation", "type"),
    "user": ("userIdentity.userName", "userIdentity.user", "TargetUserName", "user.name", "username", "user",
             "user_id", "account", "email", "actor", "userIdentity.arn"),
    "role": ("userIdentity.role", "user.role", "role"),
    "ip": ("sourceIPAddress", "source.ip", "source_ip", "src_ip", "client_ip", "IpAddress", "remote_addr", "ip", "host_ip"),
    "outcome": ("outcome", "status", "result", "responseElements.ConsoleLogin", "success"),
    "path": ("requestParameters.path", "path", "url", "uri", "endpoint"),
}
LOGIN_NAMES = {"login", "logon", "signin", "userlogin", "consolelogin", "authentication", "auth",
               "loginfailed", "loginfailure", "loginsuccess", "failedlogin"}
WIN_IDS = {"4624": ("ConsoleLogin", "Success"), "4625": ("ConsoleLogin", "Failure"), "4740": ("AccountLocked", "Success")}

ACCESS = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([A-Z]+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
SSH = re.compile(r'^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd(?:-session)?\[\d+\]: '
                 r'(Failed|Accepted) \S+ for (?:invalid user )?(.*?) from (\S+) port')
STATIC = re.compile(r"\.(css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf)(\?|$)", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I)
INJECTION = re.compile(r"<script|union\s+(all\s+)?select|'\s*or\s+['\d]|sleep\(\d|information_schema", re.I)


def _key(name):
    return re.sub(r"[_\- ]", "", str(name).lower())


def _flatten(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    for k, v in obj.items():
        name = prefix + _key(k)
        if isinstance(v, dict) and depth < 4:
            _flatten(v, name + ".", out, depth + 1)
        else:
            out[name] = v
    return out


def _pick(flat, field):
    for alias in FIELDS[field]:
        v = flat.get(".".join(_key(p) for p in alias.split(".")))
        if v not in (None, "", "-") and not isinstance(v, (dict, list)):
            return v
    return None


def _iso(value):
    """Any common timestamp -> UTC ISO string, or "" if unreadable."""
    text = str(value if value is not None else "").strip()
    try:
        if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
            n = float(text)
            d = datetime.fromtimestamp(n / 1000 if n > 1e11 else n, timezone.utc)
        elif re.match(r"\d\d/[A-Z][a-z]{2}/\d{4}:", text):
            d = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        elif re.match(r"[A-Z][a-z]{2}\s+\d", text):   # syslog has no year
            now = datetime.now()
            d = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
            if d > now + timedelta(days=1):
                d = d.replace(year=now.year - 1)
        else:
            d = datetime.fromisoformat(text.replace("Z", "+00:00").replace("/", "-"))
        return d.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError, OSError):
        return ""


def _event(time, name, user, ip, outcome, role="none", params=None):
    return {"eventTime": _iso(time), "eventName": str(name)[:100],
            "userIdentity": {"user": str(user)[:120], "role": str(role)[:60]},
            "sourceIPAddress": str(ip)[:64], "outcome": outcome, "requestParameters": params or {}}


def _outcome(value):
    v = str(value).strip().lower()
    if v in ("success", "successful", "succeeded", "ok", "true", "allow", "allowed", "accepted", "pass"):
        return "Success"
    if v in ("failure", "failed", "fail", "false", "deny", "denied", "error", "rejected", "blocked"):
        return "Failure"
    if v.isdigit():
        return "Failure" if int(v) >= 400 else "Success"
    return "Unknown"


def from_record(rec):
    """One JSON object or CSV row -> event, or None if it has nothing recognisable."""
    ident = rec.get("userIdentity")
    if rec.get("eventName") and isinstance(ident, dict) and ident.get("user"):
        return rec   # already SentinelAI's own format: leave it untouched
    flat = _flatten(rec)
    name, user, ip = _pick(flat, "event"), _pick(flat, "user"), _pick(flat, "ip")
    outcome = _outcome(_pick(flat, "outcome"))
    win = WIN_IDS.get(str(flat.get("eventid") or flat.get("system.eventid") or ""))
    if win:
        name, outcome = win
    elif name:
        plain = _key(name)
        if plain in LOGIN_NAMES:
            if "fail" in plain:
                outcome = "Failure"
            elif "success" in plain:
                outcome = "Success"
            name = "ConsoleLogin" if outcome != "Unknown" else name
    if str(flat.get("errorcode", "")).lower() in ("accessdenied", "client.unauthorizedoperation"):
        name, outcome = "AccessDenied", "Failure"
    if not name or not (user or ip):
        return None
    path = _pick(flat, "path")
    params = dict(rec["requestParameters"]) if isinstance(rec.get("requestParameters"), dict) else {}
    if path:
        params["path"] = str(path)[:200]
    return _event(_pick(flat, "time"), name, user or ip, ip or "unknown", outcome, _pick(flat, "role") or "none", params)


def from_access_log(m):
    ip, user, when, method, path, status, _agent = m.groups()
    status, decoded = int(status), unquote_plus(path)
    if STATIC.search(path) and status < 400:
        return []   # page assets would look like a burst of activity
    who = user if user != "-" else ip
    params = {"path": path[:200], "status": status, "method": method}
    name, outcome = "HTTPRequest", "Failure" if status >= 400 else "Success"
    if method == "POST" and re.search(r"log[-_]?in|sign[-_]?in", path, re.I) and status in (302, 303, 401, 403):
        name = "ConsoleLogin"
    elif status == 403:
        name = "AccessDenied"
    elif status == 404:
        name = "PageNotFound"
    elif status >= 500:
        name = "ServerError"
    events = [_event(when, name, who, ip, outcome, params=params)]
    for flag, pattern in (("PathTraversal", TRAVERSAL), ("SuspiciousInput", INJECTION)):
        if pattern.search(decoded):
            events.append(_event(when, flag, who, ip, outcome, params=params))
    return events


def _records(data):
    if isinstance(data, dict):
        for key in ("Records", "events", "logs", "value"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    return data if isinstance(data, list) else []


def normalize(raw):
    """Return (events, number_of_entries_that_could_not_be_read)."""
    text = raw.lstrip("\ufeff").strip()
    if not text:
        return [], 0
    events, skipped = [], 0

    def add(rec):
        nonlocal skipped
        e = from_record(rec) if isinstance(rec, dict) else None
        if e:
            events.append(e)
        else:
            skipped += 1

    if text[0] in "[{":   # one JSON document (array, wrapper, or pretty-printed object)
        try:
            for rec in _records(json.loads(text)):
                add(rec)
            return events, skipped
        except (ValueError, RecursionError):
            pass   # JSON lines

    lines = text.splitlines()
    header = [_key(h) for h in next(csv.reader([lines[0]]), [])]
    known = {_key(a) for names in FIELDS.values() for a in names} | {"eventid"}
    if lines[0][0] not in "[{" and len(header) >= 3 and sum(h in known for h in header) >= 2:
        try:
            for row in csv.DictReader(io.StringIO(text)):
                add({k: v for k, v in row.items() if k})
        except csv.Error:
            skipped += 1
        return events, skipped

    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                add(json.loads(line))
            except (ValueError, RecursionError):
                skipped += 1
        elif m := ACCESS.match(line):
            events.extend(from_access_log(m))
        elif m := SSH.match(line):
            when, result, user, ip = m.groups()
            events.append(_event(when, "ConsoleLogin", user, ip, "Success" if result == "Accepted" else "Failure"))
        else:
            skipped += 1
    return events, skipped
