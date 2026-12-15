# SentinelAI + Campus Connect

A fake university portal (Campus Connect) that writes audit logs to a database, and a local AI agent (SentinelAI) that reads those logs and flags attacks.
Stack: Python, Flask, Neon Postgres, Render, LangGraph, and the Adaption API (Gemma 4 31B).

## Architecture
Student/attacker -> Campus Connect (Render, free) -> Neon Postgres (users, records, fees, audit_logs)
SentinelAI -> reads audit_logs from Neon -> deterministic rules + Adaption API (Gemma 4 31B) -> incident report

AI explanations use the hosted Adaption API. Detection rules and incident correlation remain local Python logic and continue to work when the API is unavailable.

## A. Local setup (do this first, it's your backup)
1. Install Python 3.10+ and create an Adaption API key in [Adaption Settings](https://adaptionlabs.ai/app/settings).
2. Windows: `setup.bat`   |   Mac/Linux: `./setup.sh`   (creates venv, installs packages, creates .env)
3. Terminal 1: activate venv, `cd campus_connect`, `python app.py`  -> http://127.0.0.1:5001
4. In `.env`, set `ADAPTION_API_KEY` and `SENTINEL_MODEL=gemma-4-31b-it`.
5. Terminal 2: activate venv, `cd sentinelai`, `python web.py`      -> http://127.0.0.1:5002
With DATABASE_URL blank in .env, both use a local SQLite file (campus_connect/campus.db). Delete it to reset.

## B. Put it in the cloud (free, no card needed for these tiers)
1. Neon: sign up at neon.com, create a project, copy the Postgres connection string (starts with postgresql://, ends with sslmode=require).
2. GitHub: create a repo and push this folder (the .gitignore keeps .env and venv out).
3. Render: New > Web Service > pick your repo, then set:
   - Root Directory: `campus_connect`
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `gunicorn app:app`
   - Instance Type: Free
   - Environment variables: `DATABASE_URL` (the Neon string), `SECRET_KEY` (any long random text), `PYTHON_VERSION` = `3.12.7`
4. Deploy. Your link is https://<name>.onrender.com. Free services sleep when idle, so open the link ~1 minute before recording or presenting.
5. Point SentinelAI at the same database: put the same `DATABASE_URL` in the .env file in the project root, then run `python web.py` locally.

## C. Demo video script (about 3 minutes)
1. Open the Render link. Show the landing page and log in as student `aarav` / `Aarav@campus26`. Show the dashboard.
2. Show that `/admin` is blocked (access denied).
3. Type the URL `/admin/edit/meera` directly. It opens (broken access control). Change Meera's DBMS marks to 99 and save.
4. Log in as `meera` (`Meera@campus26`) in another window to show her marks really changed (optional).
5. Open SentinelAI (http://127.0.0.1:5002), click "Raw logs". The red row shows `UpdateRecord` by `aarav (student)` targeting `meera`.
6. Go back to "Analyze", click "Analyze live portal logs". The agent flags: "Unauthorized record modification" (HIGH), with the marks change, an explanation, and remediation steps.
7. Optional extras: fail 5 logins on `sharma` (brute force), or open `/fees/meera` as aarav (data snooping).

## Logins
Students (password = Name@campus26): aarav, meera, rohan, plus (after seeding) ananya, kabir, ishita, sameer, priya, dev, tanvi, arjun
Faculty: sharma / Prof#sharma77, mishra / Prof#mishra55 (mishra exists after seeding)

## Make the logs look busy (do this once, before recording)
In the project root with the venv active: `cd campus_connect` then `python seed_demo.py`
It adds 8 students + 1 faculty and ~275 realistic normal events spread over ~28 hours (logins, dashboard views, fees, notices, legit faculty edits). No attacks are added, so your live attack stands out. It writes to whichever database your .env points to (local SQLite, or Neon if DATABASE_URL is set). Note in your report that this background traffic is simulated.

## Notes
- The portal is DELIBERATELY vulnerable (/admin/edit/<id> and /fees/<id> skip role and ownership checks). All data is fake. Take the Render service down after your viva.
- Never commit .env or paste the DATABASE_URL anywhere public.
- Troubleshooting: if SentinelAI says it can't read the database, check DATABASE_URL in .env. If the explanation says "rule-based fallback", check `ADAPTION_API_KEY`, the model ID, internet access, and your Adaption account usage.

## Live monitoring (detects things as they happen)
Open SentinelAI > **Live monitor** (http://127.0.0.1:5002/live). It re-checks the audit log every 4 seconds. A new suspicious action shows up as a red NEW alert within seconds, with an instant rule-based explanation. The Adaption API then writes a fuller analysis in the background. If the API is unavailable, the monitor keeps its immediate rule-based explanation.
It detects: students editing records, viewing other students' fees, probing admin pages, 3+ failed logins (and a later success), 5+ failed logins (brute force), and SQL/script-injection-style login input.

Before evaluators test it, start clean: stop the portal, then in campus_connect run `python reset_demo.py`, then `python seed_demo.py`.

### Option: let evaluators see the monitor via a link too (rule-based mode)
SentinelAI can also run on Render with hosted AI explanations. Create a second Web Service from the same repo: Root Directory `sentinelai`, Build `pip install -r requirements.txt`, Start `gunicorn web:app --workers 1 --threads 4`, and set `DATABASE_URL`, `ADAPTION_API_KEY`, `SENTINEL_MODEL=gemma-4-31b-it`, and `PYTHON_VERSION=3.12.7`. Keep the API key in Render environment variables; never put it in source control. Set `SENTINEL_NO_LLM=1` only if you intentionally want rule-based-only mode.
The monitor page shows only fake demo data, but anyone with the link can see the log, so take it down after evaluation.

## Dynamic detection (what changed)
1. **Editable rules at runtime**: open SentinelAI > Rules (http://127.0.0.1:5002/rules). Add a rule ("event X, by role Y, N times within M minutes"), switch it off, or delete it. The live monitor applies it within seconds. Rules live in sentinelai/rules.json. Built-in rules (marks tampering, brute force, injection, probing...) always run.
2. **Learns normal behaviour from the log**: flags a login from an IP the user has never used (LOW) and a sudden burst of requests far above that user's usual rate (MEDIUM). It needs history first, so run `python seed_demo.py` once.
3. **Correlates alerts into incidents**: all alerts for one actor become one incident that escalates as the attack unfolds (LOW -> MEDIUM -> CRITICAL), shown as an attack chain. The Adaption model gets the whole chain, the user's normal behaviour and recent timeline, and answers with a verdict, attack type, what happened and actions (one model call per incident instead of one per alert).
Demo idea: log in as aarav, open /admin (denied), view /fees/meera, edit meera's marks. Watch one incident grow from LOW to CRITICAL on the live monitor. Then add a new rule on the Rules page and trigger it.
Limits: the thresholds are simple heuristics, not trained models; AI explanations depend on Adaption API availability and account limits; a legit login from a new location shows as LOW; on Render rules.json resets whenever the service restarts.


## D. Multi-application integrations (submission MVP)

SentinelAI now supports registering additional applications from **Applications** in the dashboard or `POST /api/integrations`.

- An application URL is an identifier and dashboard link; it does **not** grant access to private logs, sessions, databases, or user activity.
- Each registered application receives a unique webhook token. Copy it when created; it is displayed only once.
- The application (or its authorized backend/agent) sends normalized audit events to `POST /api/webhooks/<application_id>` with the `X-Sentinel-Token` header.
- Events are stored separately from Campus Connect and included in the same detection, correlation, and incident-analysis pipeline.
- Campus Connect remains the built-in demonstration integration and is read directly from its configured SQLite/Neon audit database.

Example event format:

```json
{
  "events": [
    {
      "eventTime": "2026-12-15T10:00:00Z",
      "eventName": "ConsoleLogin",
      "userIdentity": {"user": "demo-user", "role": "student"},
      "sourceIPAddress": "203.0.113.10",
      "outcome": "Failure",
      "requestParameters": {"reason": "invalid credentials"}
    }
  ]
}
```

Example sender:

```python
import requests

requests.post(
    "https://YOUR-SENTINELAI-HOST/api/webhooks/YOUR_APPLICATION_ID",
    headers={"X-Sentinel-Token": "YOUR_WEBHOOK_TOKEN"},
    json={"events": [event]},
    timeout=10,
)
```

The webhook accepts 1–100 events per request and caps the JSON payload at 64 KB. Use HTTPS in deployments. Keep the webhook token secret and rotate it by deleting/recreating the integration if exposed. For a production deployment, add user authentication/authorization to the SentinelAI dashboard and persistent storage for integration records/events before exposing it publicly. Do not deploy the deliberately vulnerable Campus Connect demo as a real service.

### Current MVP boundaries

The MVP demonstrates the reusable integration contract using Campus Connect plus an authenticated webhook for other applications. It does not automatically extract private logs from an arbitrary URL, crawl or exploit websites, or provide universal compatibility without an app-side API, webhook, or monitoring agent. URL registration alone is not proof of ownership or permission; obtain authorization before connecting an application.
