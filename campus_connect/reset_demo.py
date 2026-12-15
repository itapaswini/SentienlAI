# Wipes ALL portal data (users, marks, fees, notices, audit logs) and rebuilds the original demo data.
# Use it before the real demo so evaluators start from a clean log.  Run:  python reset_demo.py
# Then (optional) make the log look busy again:  python seed_demo.py
import app as a
with a.app.app_context():
    for t in ["audit_logs", "assignments", "notices", "fees", "records", "users"]:
        a.q(f"DROP TABLE IF EXISTS {t}", write=True)
    a.init_db()
    print("Reset done. Database is back to the 4 original demo users and an empty audit log.")
