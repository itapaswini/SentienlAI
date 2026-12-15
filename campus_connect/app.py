
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import (
    Flask, request, session, redirect, url_for,
    render_template, Response, abort, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


HERE = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

SUBJECTS = [
    "DBMS",
    "Operating Systems",
    "Computer Networks",
    "Cloud Computing",
]

TIMETABLE = {
    "Mon": ["9:00 DBMS (Lab 2)", "11:00 Computer Networks"],
    "Tue": ["10:00 Operating Systems", "2:00 Cloud Computing"],
    "Wed": ["9:00 Computer Networks", "11:00 DBMS"],
    "Thu": ["10:00 Cloud Computing (Lab 4)", "2:00 Operating Systems"],
    "Fri": ["9:00 DBMS", "12:00 Mentoring hour"],
}

PG = os.environ.get("DATABASE_URL")
DB = os.environ.get("CAMPUS_DB", os.path.join(HERE, "campus.db"))


def postgres_connection() -> Any:
    """Create a PostgreSQL connection only when PostgreSQL is configured."""
    try:
        import psycopg2
    except ImportError as exc:
        raise RuntimeError(
            "psycopg2-binary is required when DATABASE_URL is configured."
        ) from exc

    return psycopg2.connect(PG)


def postgres_cursor(connection: Any) -> Any:
    """Create a PostgreSQL cursor that returns dictionary-like rows."""
    import psycopg2.extras

    return connection.cursor(
        cursor_factory=psycopg2.extras.RealDictCursor
    )


class Con:
    """Database wrapper supporting SQLite and PostgreSQL."""

    def __init__(self) -> None:
        self.c: Any

        if PG:
            self.c = postgres_connection()
        else:
            self.c = sqlite3.connect(DB)
            self.c.row_factory = sqlite3.Row

    def execute(self, sql: str, args: tuple = ()) -> Any:
        if PG:
            cur = postgres_cursor(self.c)
            cur.execute(sql.replace("?", "%s"), args)
            return cur

        return self.c.execute(sql, args)

    def executemany(self, sql: str, rows: list) -> None:
        for row in rows:
            self.execute(sql, row)

    def commit(self) -> None:
        self.c.commit()

    def close(self) -> None:
        self.c.close()


def q(
    sql: str,
    args: tuple = (),
    one: bool = False,
    write: bool = False,
) -> Any:
    """Execute a query and return one row or all rows."""

    if not hasattr(g, "con"):
        g.con = Con()

    cur = g.con.execute(sql, args)
    rows = cur.fetchall() if cur.description else []

    if write:
        g.con.commit()

    return (rows[0] if rows else None) if one else rows


@app.teardown_appcontext
def _close(_: Any) -> None:
    connection = g.pop("con", None)

    if connection:
        connection.close()


def client_ip() -> str:
    forwarded_ip = request.headers.get("X-Forwarded-For")

    if forwarded_ip:
        return forwarded_ip.split(",")[0].strip()

    return request.remote_addr or ""


def init_db() -> None:
    serial_type = (
        "SERIAL PRIMARY KEY"
        if PG
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )

    con = Con()

    statements = [
        """
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            pw TEXT,
            role TEXT,
            name TEXT,
            roll TEXT,
            fails INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS records(
            username TEXT,
            subject TEXT,
            marks INTEGER,
            attendance INTEGER,
            PRIMARY KEY(username, subject)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS fees(
            username TEXT PRIMARY KEY,
            total INTEGER,
            paid INTEGER
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS notices(
            id {serial_type},
            title TEXT,
            posted_by TEXT,
            day TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS assignments(
            id {serial_type},
            subject TEXT,
            title TEXT,
            due TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS audit_logs(
            id {serial_type},
            event TEXT
        )
        """,
    ]

    for statement in statements:
        con.execute(statement)

    con.commit()

    existing_users = con.execute(
        "SELECT COUNT(*) AS c FROM users"
    ).fetchall()[0]["c"]

    if existing_users:
        con.close()
        return

    users = [
        ("aarav", "Aarav@campus26", "student", "Aarav Mishra", "UCSE24011"),
        ("meera", "Meera@campus26", "student", "Meera Das", "UCSE24032"),
        ("rohan", "Rohan@campus26", "student", "Rohan Patra", "UCSE24047"),
        ("sharma", "Prof#sharma77", "admin", "Prof. Sharma", "FAC-102"),
    ]

    for username, password, role, name, roll in users:
        con.execute(
            """
            INSERT INTO users(username,pw,role,name,roll)
            VALUES(?,?,?,?,?)
            """,
            (
                username,
                generate_password_hash(password),
                role,
                name,
                roll,
            ),
        )

    data = {
        "aarav": [(72, 81), (65, 78), (70, 84), (80, 90)],
        "meera": [(88, 94), (91, 96), (85, 92), (90, 95)],
        "rohan": [(55, 62), (48, 58), (52, 66), (60, 70)],
    }

    for username, records in data.items():
        for subject, (marks, attendance) in zip(SUBJECTS, records):
            con.execute(
                "INSERT INTO records VALUES(?,?,?,?)",
                (username, subject, marks, attendance),
            )

    con.executemany(
        "INSERT INTO fees VALUES(?,?,?)",
        [
            ("aarav", 85000, 85000),
            ("meera", 85000, 60000),
            ("rohan", 85000, 42500),
        ],
    )

    con.execute(
        "INSERT INTO notices(title,posted_by,day) VALUES(?,?,?)",
        (
            "Mid-sem exams start 20 Oct. Hall tickets are on the portal.",
            "Exam Cell",
            "2026-10-01",
        ),
    )

    con.executemany(
        "INSERT INTO assignments(subject,title,due) VALUES(?,?,?)",
        [
            ("DBMS", "ER diagram + normalisation sheet", "2026-10-12"),
            ("Operating Systems", "Scheduling algorithms simulation", "2026-10-15"),
            ("Computer Networks", "Wireshark lab report", "2026-10-18"),
            ("Cloud Computing", "IAM policy case study", "2026-10-22"),
        ],
    )

    con.commit()
    con.close()


def log_event(
    name: str,
    user: str | None = None,
    role: str | None = None,
    outcome: str = "Success",
    params: dict | None = None,
) -> None:
    event = {
        "eventTime": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "eventSource": "campusconnect.local",
        "eventName": name,
        "userIdentity": {
            "user": user or "anonymous",
            "role": role or "none",
        },
        "sourceIPAddress": client_ip(),
        "userAgent": request.headers.get("User-Agent", "")[:60],
        "outcome": outcome,
        "requestParameters": params or {},
    }

    q(
        "INSERT INTO audit_logs(event) VALUES(?)",
        (json.dumps(event),),
        write=True,
    )


def me() -> Any:
    username = session.get("user")

    if not username:
        return None

    return q(
        "SELECT * FROM users WHERE username=?",
        (username,),
        one=True,
    )


@app.context_processor
def inject() -> dict:
    return {"user": me()}


def avgs(username: str) -> tuple[int, int]:
    result = q(
        """
        SELECT AVG(marks) AS m, AVG(attendance) AS a
        FROM records WHERE username=?
        """,
        (username,),
        one=True,
    )

    return round(result["m"]), round(result["a"])


def clamp(value: Any) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError):
        return 0


def login_required() -> Any:
    if not me():
        return redirect(url_for("login"))
    return None


@app.route("/")
def home() -> Any:
    user = me()

    if not user:
        return render_template("landing.html")

    if user["role"] == "admin":
        return redirect(url_for("admin"))

    log_event("ViewOwnRecord", user["username"], user["role"])

    marks_average, attendance_average = avgs(user["username"])

    return render_template(
        "dashboard.html",
        m=marks_average,
        a=attendance_average,
        subs=q(
            "SELECT * FROM records WHERE username=?",
            (user["username"],),
        ),
        notices=q("SELECT * FROM notices ORDER BY id DESC LIMIT 5"),
    )


@app.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        user = q(
            "SELECT * FROM users WHERE username=?",
            (username,),
            one=True,
        )

        if user and user["fails"] >= 5:
            log_event(
                "ConsoleLogin", username, None, "Failure",
                {"reason": "account locked"},
            )
            flash(
                "Account locked after too many attempts. Contact the admin office.",
                "err",
            )

        elif user and check_password_hash(user["pw"], password):
            q(
                "UPDATE users SET fails=0 WHERE username=?",
                (username,),
                write=True,
            )
            session["user"] = username
            log_event("ConsoleLogin", username, user["role"])
            return redirect(url_for("home"))

        else:
            if user:
                q(
                    "UPDATE users SET fails=fails+1 WHERE username=?",
                    (username,),
                    write=True,
                )

                if user["fails"] + 1 == 5:
                    log_event(
                        "AccountLocked", username, None, "Success",
                        {"reason": "5 failed logins"},
                    )

            log_event(
                "ConsoleLogin", username, None, "Failure",
                {"reason": "bad credentials"},
            )
            flash(
                "That username and password don't match. Try again.",
                "err",
            )

    return render_template("login.html")


@app.route("/logout")
def logout() -> Any:
    user = me()

    if user:
        log_event("ConsoleLogout", user["username"], user["role"])

    session.clear()
    return redirect(url_for("home"))


@app.route("/timetable")
def timetable() -> Any:
    if login_required():
        return login_required()

    user = me()
    log_event("ViewTimetable", user["username"], user["role"])

    return render_template("timetable.html", tt=TIMETABLE)


@app.route("/assignments")
def assignments() -> Any:
    if login_required():
        return login_required()

    user = me()
    log_event("ViewAssignments", user["username"], user["role"])

    return render_template(
        "assignments.html",
        items=q("SELECT * FROM assignments ORDER BY due"),
    )


@app.route("/fees/<uid>")
def fees(uid: str) -> Any:
    # INTENTIONAL VULNERABILITY #2:
    # Any logged-in user can view another student's fee information.

    if login_required():
        return login_required()

    user = me()
    fee = q(
        "SELECT * FROM fees WHERE username=?",
        (uid,),
        one=True,
    )

    if not fee:
        abort(404)

    log_event(
        "ViewFees", user["username"], user["role"],
        "Success", {"target": uid},
    )

    owner = q(
        "SELECT * FROM users WHERE username=?",
        (uid,),
        one=True,
    )

    percentage = round(100 * fee["paid"] / fee["total"])

    return render_template(
        "fees.html",
        f=fee,
        owner=owner,
        pct=percentage,
    )


@app.route("/profile", methods=["GET", "POST"])
def profile() -> Any:
    if login_required():
        return login_required()

    user = me()

    if request.method == "POST":
        current_password = request.form.get("current", "")
        new_password = request.form.get("new", "")

        if not check_password_hash(user["pw"], current_password):
            log_event(
                "ChangePassword", user["username"], user["role"],
                "Failure", {"reason": "wrong current password"},
            )
            flash("Current password is wrong.", "err")

        elif len(new_password) < 8:
            flash("New password must be at least 8 characters.", "err")

        else:
            q(
                "UPDATE users SET pw=? WHERE username=?",
                (
                    generate_password_hash(new_password),
                    user["username"],
                ),
                write=True,
            )
            log_event("ChangePassword", user["username"], user["role"])
            flash("Password changed.", "good")

    return render_template("profile.html")


@app.route("/admin")
def admin() -> Any:
    if login_required():
        return login_required()

    user = me()

    if user["role"] != "admin":
        log_event(
            "AccessDenied", user["username"], user["role"],
            "Failure", {"path": "/admin"},
        )
        return render_template("forbidden.html"), 403

    log_event("ViewAllRecords", user["username"], user["role"])

    students = q("SELECT * FROM users WHERE role='student'")
    rows = []

    for student in students:
        marks_average, attendance_average = avgs(student["username"])

        fee = q(
            "SELECT * FROM fees WHERE username=?",
            (student["username"],),
            one=True,
        )

        rows.append({
            **dict(student),
            "m": marks_average,
            "a": attendance_average,
            "f": fee,
        })

    return render_template("admin.html", rows=rows)


@app.route("/admin/notice", methods=["POST"])
def notice() -> Any:
    user = me()

    if not user or user["role"] != "admin":
        log_event(
            "AccessDenied",
            user["username"] if user else None,
            user["role"] if user else None,
            "Failure",
            {"path": "/admin/notice"},
        )
        abort(403)

    q(
        "INSERT INTO notices(title,posted_by,day) VALUES(?,?,?)",
        (
            request.form["title"][:140],
            user["name"],
            datetime.now().strftime("%Y-%m-%d"),
        ),
        write=True,
    )

    log_event("PostNotice", user["username"], user["role"])
    return redirect(url_for("admin"))


@app.route("/admin/edit/<uid>", methods=["GET", "POST"])
def edit(uid: str) -> Any:
    # INTENTIONAL VULNERABILITY #1:
    # Only checks login; does not verify administrator role.

    if login_required():
        return login_required()

    user = me()

    target = q(
        "SELECT * FROM users WHERE username=?",
        (uid,),
        one=True,
    )

    if not target or target["role"] != "student":
        abort(404)

    if request.method == "POST":
        old = {
            record["subject"]: [
                record["marks"],
                record["attendance"],
            ]
            for record in q(
                "SELECT * FROM records WHERE username=?",
                (uid,),
            )
        }

        new = {}

        for index, subject in enumerate(SUBJECTS):
            new[subject] = [
                clamp(request.form.get(f"m{index}")),
                clamp(request.form.get(f"a{index}")),
            ]

            q(
                """
                UPDATE records
                SET marks=?, attendance=?
                WHERE username=? AND subject=?
                """,
                (*new[subject], uid, subject),
                write=True,
            )

        log_event(
            "UpdateRecord", user["username"], user["role"],
            "Success",
            {"target": uid, "old": old, "new": new},
        )

        if user["role"] == "student":
            return redirect(url_for("home"))

        return redirect(url_for("admin"))

    records = q(
        "SELECT * FROM records WHERE username=?",
        (uid,),
    )

    return render_template(
        "edit.html",
        t=target,
        recs={record["subject"]: record for record in records},
        subjects=SUBJECTS,
    )


@app.route("/admin/logs")
def logs() -> Response:
    user = me()

    if not user or user["role"] != "admin":
        log_event(
            "AccessDenied",
            user["username"] if user else None,
            user["role"] if user else None,
            "Failure",
            {"path": "/admin/logs"},
        )
        abort(403)

    log_event("DownloadLogs", user["username"], user["role"])

    rows = q("SELECT event FROM audit_logs ORDER BY id")
    content = "\n".join(row["event"] for row in rows) + "\n"

    return Response(
        content,
        mimetype="application/x-ndjson",
        headers={
            "Content-Disposition": "attachment; filename=campus_logs.jsonl"
        },
    )


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(
        debug=True,
        port=int(os.environ.get("CAMPUS_PORT", 5001)),
    )
