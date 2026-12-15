"""Read Campus Connect audit logs and authorized webhook events."""
import os
import sqlite3

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from integrations import read_integration_events

LOCAL_DB = os.environ.get(
    "CAMPUS_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "campus_connect", "campus.db"),
)


def fetch_logs():
    """Return (JSONL text, source label), or (None, error)."""
    rows = []
    source = "Campus Connect"
    url = os.environ.get("DATABASE_URL")
    try:
        if url:
            import psycopg2
            with psycopg2.connect(url) as con:
                with con.cursor() as cur:
                    cur.execute("SELECT event FROM audit_logs ORDER BY id")
                    rows = cur.fetchall()
            source = "cloud database (Neon)"
        elif os.path.exists(LOCAL_DB):
            with sqlite3.connect(LOCAL_DB) as con:
                rows = con.execute("SELECT event FROM audit_logs ORDER BY id").fetchall()
            source = "local Campus Connect database"
        else:
            source = "No Campus Connect database configured"
    except Exception as ex:
        return None, f"Could not read Campus Connect logs: {ex}"

    campus_text = "\n".join(r[0] for r in rows if r and r[0])
    external_text = read_integration_events().strip()
    parts = [part for part in (campus_text, external_text) if part]
    if not parts:
        return None, "No audit events yet. Start Campus Connect or send events to a registered integration webhook."
    if external_text:
        source += " + authorized application webhooks"
    return "\n".join(parts), source
