# Adds more demo users and ~30 hours of realistic NORMAL activity so the audit log looks busy.
# It does NOT add any attacks, so your live attack in the demo video stands out.
# Run once (venv active, inside campus_connect):  python seed_demo.py     (add --force to run it again)
import random, sys
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash
import app as a

rng = random.Random(7)
EXTRA = ["Ananya Rout", "Kabir Sahoo", "Ishita Nayak", "Sameer Khan", "Priya Behera", "Dev Mohanty", "Tanvi Jena", "Arjun Panda"]
FACULTY = [("mishra", "Prof#mishra55", "Prof. Mishra", "FAC-118")]
PW = {"aarav": "Aarav@campus26", "meera": "Meera@campus26", "rohan": "Rohan@campus26", "sharma": "Prof#sharma77", "mishra": "Prof#mishra55"}

class Clock(datetime):   # lets us backdate events so the log spans many hours
    t = datetime.now(timezone.utc)
    @classmethod
    def now(cls, tz=None):
        return cls.t if tz else cls.t.replace(tzinfo=None)

def add_users():
    for i, full in enumerate(EXTRA):
        u = full.split()[0].lower(); PW[u] = f"{full.split()[0]}@campus26"
        if a.q("SELECT 1 AS x FROM users WHERE username=?", (u,), one=True): continue
        a.q("INSERT INTO users(username,pw,role,name,roll) VALUES(?,?,?,?,?)", (u, generate_password_hash(PW[u]), "student", full, f"UCSE24{51 + i:03d}"), write=True)
        for s in a.SUBJECTS:
            a.q("INSERT INTO records VALUES(?,?,?,?)", (u, s, rng.randint(52, 94), rng.randint(64, 98)), write=True)
        a.q("INSERT INTO fees VALUES(?,?,?)", (u, 85000, rng.choice([85000, 85000, 60000, 42500])), write=True)
    for u, p, full, roll in FACULTY:
        if not a.q("SELECT 1 AS x FROM users WHERE username=?", (u,), one=True):
            a.q("INSERT INTO users(username,pw,role,name,roll) VALUES(?,?,?,?,?)", (u, generate_password_hash(p), "admin", full, roll), write=True)

def step(): Clock.t += timedelta(seconds=rng.randint(15, 90))

def session(user, role, ip):
    c = a.app.test_client(); c.environ_base["REMOTE_ADDR"] = ip
    if rng.random() < 0.15:   # one typo, then the right password (not suspicious)
        c.post("/login", data={"username": user, "password": PW[user] + "x"}); step()
    c.post("/login", data={"username": user, "password": PW[user]}); step()
    if role == "student":
        c.get("/"); step()
        for path in rng.sample(["/timetable", "/assignments", f"/fees/{user}", "/profile"], rng.randint(1, 3)):
            c.get(path); step()
    else:
        c.get("/admin"); step()
        if rng.random() < 0.5:
            c.post("/admin/notice", data={"title": rng.choice(["Library closed on Sunday", "Lab record submission on Friday", "Guest lecture: cloud security", "Mid-sem seating plan is up"])}); step()
        if rng.random() < 0.4:   # a LEGIT faculty edit (should never be flagged)
            t = rng.choice([r["username"] for r in a.q("SELECT username FROM users WHERE role='student'")])
            recs = {r["subject"]: r for r in a.q("SELECT * FROM records WHERE username=?", (t,))}
            data = {}
            for i, s in enumerate(a.SUBJECTS):
                data[f"m{i}"] = min(100, recs[s]["marks"] + (2 if i == 0 else 0)); data[f"a{i}"] = recs[s]["attendance"]
            c.post(f"/admin/edit/{t}", data=data); step()
    c.get("/logout")

with a.app.app_context():
    n = a.q("SELECT COUNT(*) AS c FROM audit_logs", one=True)["c"]
    if n > 30 and "--force" not in sys.argv:
        print(f"The log already has {n} events. Run `python seed_demo.py --force` if you really want more."); sys.exit()
    add_users()
    a.datetime = Clock
    students = [r["username"] for r in a.q("SELECT username FROM users WHERE role='student'")]
    staff = [u for u, *_ in FACULTY] + ["sharma"]
    N = 60
    start = datetime.now(timezone.utc) - timedelta(hours=30)
    for i in range(N):
        Clock.t = start + timedelta(hours=28 * i / N, seconds=rng.randint(0, 600))
        if rng.random() < 0.18: user, role = rng.choice(staff), "admin"
        else: user, role = rng.choice(students), "student"
        ip = f"10.1.{4 + students.index(user) % 6 if role == 'student' else 1}.{20 + (hash(user) % 200)}"
        session(user, role, ip)
    total = a.q("SELECT COUNT(*) AS c FROM audit_logs", one=True)["c"]
    print(f"Done. Audit log now has {total} events across {N} sessions. All users and passwords are in the README.")
