
"""Application registry and authenticated webhook ingestion for SentinelAI.

A URL identifies an application; it does not grant access to private activity.
Applications send audit events to the webhook using their per-application token.
"""

import hashlib
import ipaddress
import hmac
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))

APPS_FILE = os.environ.get(
    "SENTINEL_APPS_FILE",
    os.path.join(HERE, "applications.json")
)

EVENTS_FILE = os.environ.get(
    "SENTINEL_EVENTS_FILE",
    os.path.join(HERE, "integration_events.jsonl")
)

_LOCK = threading.Lock()
MAX_EVENT_BYTES = 64 * 1024


def _read_apps():
    try:
        with open(APPS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        return data if isinstance(data, list) else []

    except (OSError, ValueError):
        return []


def _write_apps(apps):
    directory = os.path.dirname(APPS_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)

    temp = APPS_FILE + ".tmp"

    with open(temp, "w", encoding="utf-8") as f:
        json.dump(apps, f, indent=2)

    os.replace(temp, APPS_FILE)


def validate_app_url(value):
    value = (value or "").strip()

    if len(value) > 2048:
        raise ValueError("URL is too long.")

    parsed = urlsplit(value)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            "Enter a valid http:// or https:// application URL."
        )

    if parsed.username or parsed.password:
        raise ValueError(
            "Do not put credentials in the application URL."
        )

    host = parsed.hostname.lower().rstrip(".")

    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
    ):
        raise ValueError(
            "Localhost and local-network URLs cannot be registered."
        )

    try:
        address = ipaddress.ip_address(host)

        if not address.is_global:
            raise ValueError(
                "Private, loopback, and reserved IP addresses cannot be registered."
            )

    except ValueError as ex:
        if "cannot be registered" in str(ex):
            raise

    if not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ValueError("The URL hostname is invalid.")

    return value


def list_apps():
    with _LOCK:
        return [
            {
                k: a.get(k)
                for k in (
                    "id",
                    "name",
                    "url",
                    "created_at",
                    "last_event_at",
                    "event_count",
                )
            }
            for a in _read_apps()
        ]


def create_app(name, url):
    name = (name or "").strip()[:80]

    if not name:
        raise ValueError("Application name is required.")

    url = validate_app_url(url)

    token = secrets.token_urlsafe(32)
    app_id = secrets.token_hex(6)

    record = {
        "id": app_id,
        "name": name,
        "url": url,
        "token_hash": hashlib.sha256(
            token.encode()
        ).hexdigest(),
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),
        "last_event_at": None,
        "event_count": 0,
    }

    with _LOCK:
        apps = _read_apps()

        if any(
            a.get("url", "").rstrip("/") == url.rstrip("/")
            for a in apps
        ):
            raise ValueError(
                "That application URL is already registered."
            )

        apps.append(record)
        _write_apps(apps)

    return (
        {
            k: record[k]
            for k in ("id", "name", "url", "created_at")
        },
        token,
    )


def ingest_events(app_id, token, events):
    if not isinstance(events, list) or not events or len(events) > 100:
        raise ValueError(
            "Send between 1 and 100 events per request."
        )

    encoded = json.dumps(
        events,
        separators=(",", ":")
    ).encode("utf-8")

    if len(encoded) > MAX_EVENT_BYTES:
        raise ValueError(
            "Webhook payload exceeds 64 KB."
        )

    with _LOCK:
        apps = _read_apps()

        app = next(
            (a for a in apps if a.get("id") == app_id),
            None
        )

        if not app:
            return False, "Unknown application."

        supplied = hashlib.sha256(
            (token or "").encode()
        ).hexdigest()

        if not hmac.compare_digest(
            supplied,
            app.get("token_hash", "")
        ):
            return False, "Invalid integration token."

        now = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        normalized = []

        for item in events:
            if not isinstance(item, dict):
                continue

            # Safely normalize user identity.
            user_identity = item.get("userIdentity")

            if not isinstance(user_identity, dict):
                user_identity = {}

            # Safely normalize request parameters.
            request_parameters = item.get("requestParameters")

            if not isinstance(request_parameters, dict):
                request_parameters = {}

            request_parameters = dict(request_parameters)

            event = {
                "eventTime": str(
                    item.get("eventTime") or now
                )[:40],

                "eventSource": str(
                    item.get("eventSource") or app["name"]
                )[:120],

                "eventName": str(
                    item.get("eventName") or "ApplicationEvent"
                )[:100],

                "userIdentity": {
                    "user": (
                        app["name"]
                        + "/"
                        + str(
                            user_identity.get("user") or "unknown"
                        )
                    )[:120],

                    "role": str(
                        user_identity.get("role") or "unknown"
                    )[:60],
                },

                "sourceIPAddress": str(
                    item.get("sourceIPAddress") or "unknown"
                )[:64],

                "userAgent": str(
                    item.get("userAgent") or ""
                )[:160],

                "outcome": str(
                    item.get("outcome") or "Unknown"
                )[:40],

                "requestParameters": request_parameters,

                "applicationId": app_id,
                "applicationName": app["name"],
            }

            target = event["requestParameters"].get("target")

            if target is not None:
                event["requestParameters"]["target"] = (
                    app["name"] + "/" + str(target)[:100]
                )

            normalized.append(event)

        if not normalized:
            raise ValueError(
                "No valid event objects were provided."
            )

        events_directory = os.path.dirname(EVENTS_FILE)

        if events_directory:
            os.makedirs(events_directory, exist_ok=True)

        with open(EVENTS_FILE, "a", encoding="utf-8") as f:
            for event in normalized:
                f.write(
                    json.dumps(
                        event,
                        separators=(",", ":")
                    ) + "\n"
                )

        app["last_event_at"] = now

        app["event_count"] = (
            int(app.get("event_count", 0))
            + len(normalized)
        )

        _write_apps(apps)

    return True, len(normalized)


def read_integration_events():
    try:
        with open(EVENTS_FILE, "r", encoding="utf-8") as f:
            return f.read()

    except OSError:
        return ""
