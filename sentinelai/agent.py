# SentinelAI agent (LangGraph): parse -> detect -> correlate -> explain -> report
# Detection is dynamic in three ways:
#   1. Rules you can add/toggle at runtime (rules.json, edited from the /rules page)
#   2. Behaviour learned from the log itself (unfamiliar IPs, activity bursts)
#   3. Findings are correlated into one incident per actor, and the LLM explains the whole attack chain
import json, os, re
from collections import Counter, defaultdict, deque
from datetime import datetime
from typing import TypedDict
from langgraph.graph import StateGraph, END

MODEL = os.environ.get("SENTINEL_MODEL", "gemma-4-31b-it")
USE_LLM = os.environ.get("SENTINEL_NO_LLM") != "1"   # set to 1 to skip the LLM
RULES_FILE = os.environ.get("SENTINEL_RULES", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json"))

class State(TypedDict, total=False):
    raw: str
    events: list
    bad_lines: int
    findings: list
    incidents: list
    report: dict

R_TAMPER, R_SNOOP = "Unauthorized record modification", "Access to another user's data"
R_GUESS, R_BRUTE = "Possible credential guessing", "Brute-force attack"
R_PROBE, R_INJ, R_REPEAT = "Probing restricted pages", "Suspicious login input (possible injection)", "Repeated failed logins"
R_NEWIP, R_BURST = "Login from an unfamiliar IP", "Unusual burst of activity"
SEV = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
GENERIC = "This activity matched a detection rule. Steps: 1) Confirm whether it was authorised. 2) Reset the account's credentials if in doubt. 3) Tune the rule if it was a false alarm."
FALLBACK = {   # used when the hosted AI service is unavailable, so the demo never breaks
    R_TAMPER: "A student account used a faculty-only edit endpoint, which points to broken access control. Steps: 1) Restore the original marks from backup. 2) Enforce role checks on every /admin route. 3) Review the user's other activity.",
    R_SNOOP: "A student opened another student's fee record by changing the ID in the URL (an IDOR flaw). Steps: 1) Check that the ID belongs to the logged-in user server-side. 2) Review what was viewed. 3) Add rate limits and alerts.",
    R_GUESS: "Several failed logins were followed by a success on the same account, so the password may have been guessed. Steps: 1) Force a password reset. 2) Check what the account did after login. 3) Enable MFA.",
    R_BRUTE: "Many failed logins hit one account in a row, which is a classic brute-force pattern. Steps: 1) Keep the account locked and verify the owner. 2) Block the source IP. 3) Enable MFA and stronger password rules.",
    R_PROBE: "A user kept requesting restricted admin pages and was refused, which looks like probing for a way in. Steps: 1) Review everything else this account did. 2) Confirm every admin route enforces roles. 3) Alert on repeated denials.",
    R_INJ: "The login form received characters typical of SQL or script injection. Steps: 1) Confirm queries are parameterised and input is escaped. 2) Block the source IP if it repeats. 3) Add a web application firewall rule.",
    R_REPEAT: "Several failed logins in a row on one account, which may be password guessing. Steps: 1) Watch for a later success. 2) Warn the account owner. 3) Lock the account at the threshold.",
    R_NEWIP: "A known account signed in from an address it has not used before, which can mean stolen credentials. Steps: 1) Confirm with the account owner. 2) Check what the session did. 3) Require MFA for new locations.",
    R_BURST: "One account made far more requests in a minute than it normally does, which suggests a script or scraper. Steps: 1) Check the source IP and user agent. 2) Add rate limiting. 3) Review the data that was touched.",
}

def who(e):  return e.get("userIdentity", {}).get("user", "anonymous")
def role(e): return e.get("userIdentity", {}).get("role", "none")
def ts(e):
    try: return datetime.fromisoformat(e.get("eventTime", "")).timestamp()
    except ValueError: return 0.0
def brief(e):
    return {"time": e.get("eventTime"), "event": e.get("eventName"), "user": who(e), "role": role(e),
            "ip": e.get("sourceIPAddress"), "outcome": e.get("outcome"), "params": e.get("requestParameters", {}), "i": e.get("_i", 0)}

# ---------- editable rules (rules.json) ----------
def load_rules():
    try:
        with open(RULES_FILE) as f: return json.load(f)
    except (OSError, ValueError): return []

def save_rules(rules):
    with open(RULES_FILE, "w") as f: json.dump(rules, f, indent=2)

def custom_rules(events, add):
    for r in load_rules():
        if not r.get("enabled", True): continue
        groups = defaultdict(list)
        for e in events:
            if (e.get("eventName") == r.get("event") and (not r.get("role") or role(e) == r["role"])
                    and (not r.get("outcome") or e.get("outcome") == r["outcome"])):
                groups[who(e)].append(e)
        win, need = int(r.get("window_min", 10)) * 60, int(r.get("count", 1))
        for u, l in groups.items():
            i = 0
            for j in range(len(l)):
                while ts(l[j]) - ts(l[i]) > win: i += 1
                if j - i + 1 >= need:
                    add(r["name"], r.get("severity", "MEDIUM"), u, f"{j - i + 1} '{r['event']}' events by '{u}' within {r.get('window_min', 10)} min (custom rule: {r['name']}).", l[i:j + 1][-5:], l[i]["eventTime"])
                    break

# ---------- behaviour learned from the log itself ----------
def learned_behaviour(events, add):
    ips, logins = defaultdict(set), defaultdict(int)
    win, peak, flagged = defaultdict(deque), defaultdict(int), {}
    for e in events:
        u, t = who(e), ts(e)
        if e.get("eventName") == "ConsoleLogin" and e.get("outcome") == "Success":
            ip = e.get("sourceIPAddress")
            if logins[u] >= 2 and len(ips[u]) <= 2 and ip not in ips[u]:
                add(R_NEWIP, "LOW", u, f"'{u}' logged in from {ip}, an address not seen in their {logins[u]} earlier logins ({', '.join(sorted(ips[u]))}).", [e], e["eventTime"])
            ips[u].add(ip); logins[u] += 1
        d = win[u]
        if d and t - d[0][0] > 60: peak[u] = max(peak[u], len(d))   # a finished minute becomes part of the baseline
        d.append((t, e))
        while d and t - d[0][0] > 60: d.popleft()
        n = len(d)
        if n >= 12 and n >= 3 * max(peak[u], 1) and t - flagged.get(u, -999) > 120:
            flagged[u] = t
            add(R_BURST, "MEDIUM", u, f"'{u}' made {n} requests within 60 seconds. Their busiest earlier minute had {peak[u]}.", [x for _, x in list(d)[-5:]], e["eventTime"])

# ---------- graph nodes ----------
def parse_node(s):
    events, bad = [], 0
    for line in s["raw"].splitlines():
        if not line.strip(): continue
        try: events.append(json.loads(line))
        except json.JSONDecodeError: bad += 1
    events.sort(key=lambda e: e.get("eventTime", ""))   # stable sort keeps file order
    return {"events": events, "bad_lines": bad}

def rules_node(s):
    F, denied, streak = [], defaultdict(list), defaultdict(list)
    for i, e in enumerate(s["events"]): e["_i"] = i   # keeps same-second events in order
    def add(rule, sev, user, desc, evidence, key):   # key = stable id so live mode explains each incident once
        F.append({"rule": rule, "severity": sev, "user": user, "description": desc, "key": f"{rule}|{user}|{key}",
                  "evidence": [brief(e) for e in evidence][:8]})
    for e in s["events"]:
        n, u, p, t = e.get("eventName"), who(e), e.get("requestParameters", {}), e.get("eventTime", "")
        if n == "AccessDenied":
            denied[u].append(e)
        elif n == "UpdateRecord" and role(e) == "student":
            probe = " right after being denied on an admin page" if denied.get(u) else ""
            chg = []
            for sub_, nv in (p.get("new") or {}).items():
                ov = (p.get("old") or {}).get(sub_)
                if ov and ov[0] != nv[0]: chg.append(f"{sub_} marks {ov[0]} -> {nv[0]}")
                if ov and ov[1] != nv[1]: chg.append(f"{sub_} attendance {ov[1]}% -> {nv[1]}%")
            who_ = "their own" if p.get("target") == u else f"{p.get('target')}'s"
            add(R_TAMPER, "HIGH", u, f"Student '{u}' edited {who_} academic record{probe}." + (" Changes: " + "; ".join(chg) + "." if chg else ""), denied.get(u, [])[-1:] + [e], t)
        elif n == "ViewFees" and role(e) == "student" and p.get("target") != u:
            add(R_SNOOP, "MEDIUM", u, f"Student '{u}' viewed the fee page of '{p.get('target')}'.", [e], t)
        elif n == "ConsoleLogin":
            if e.get("outcome") == "Failure":
                streak[u].append(e)
                if re.search(r"['\";<>]|--|\bunion\b|\bselect\b|\bor\b\s+\d", u, re.I):
                    add(R_INJ, "HIGH", u[:40], f"Login attempt with injection-style input: {u[:60]!r}.", [e], t)
            else:
                if len(streak[u]) >= 3:
                    add(R_GUESS, "HIGH", u, f"{len(streak[u])} failed logins for '{u}' were followed by a successful login.", streak[u][-3:] + [e], t)
                streak[u] = []
    for u, l in streak.items():
        if len(l) >= 5:
            add(R_BRUTE, "HIGH", u, f"{len(l)} consecutive failed logins on '{u}' (account locked) from {l[-1].get('sourceIPAddress')}.", l[-4:], l[0]["eventTime"])
        elif len(l) >= 3:
            add(R_REPEAT, "MEDIUM", u, f"{len(l)} failed logins in a row for '{u}' with no success yet.", l[-3:], l[0]["eventTime"])
    for u, l in denied.items():
        paths = sorted({x.get("requestParameters", {}).get("path", "?") for x in l})
        add(R_PROBE, "MEDIUM", u, f"'{u}' was refused {len(l)} time(s) on restricted pages: {', '.join(paths)}.", l[-4:], l[0]["eventTime"])
    learned_behaviour(s["events"], add)
    custom_rules(s["events"], add)
    return {"findings": F}

def baseline_text(events, actor, before, by_ip):
    hist = [e for e in events if (e.get("sourceIPAddress") == actor if by_ip else who(e) == actor) and e.get("eventTime", "") < before]
    if len(hist) < 5: return "No meaningful history for this actor (new or rarely seen)."
    acts = ", ".join(f"{n} x{c}" for n, c in Counter(e.get("eventName") for e in hist).most_common(5))
    ips = ", ".join(i for i, _ in Counter(e.get("sourceIPAddress") for e in hist).most_common(2))
    return f"{len(hist)} earlier events. Usual actions: {acts}. Usual IPs: {ips}."

def correlate_node(s):
    groups = defaultdict(list)
    for f in s["findings"]:
        groups[f["evidence"][-1]["ip"] if f["rule"] == R_INJ else f["user"]].append(f)
    incs = []
    for actor, fs in groups.items():
        by_ip = fs[0]["rule"] == R_INJ
        fs.sort(key=lambda f: f["evidence"][-1]["i"])
        kinds = {f["rule"] for f in fs}
        sev = max((f["severity"] for f in fs), key=SEV.get)
        if len(kinds) >= 3 or (SEV[sev] >= 2 and len(kinds) >= 2): sev = "CRITICAL"   # several stages = an attack chain
        mine = [e for e in s["events"] if (e.get("sourceIPAddress") == actor if by_ip else who(e) == actor)]
        first = min(e["time"] or "" for e in fs[0]["evidence"])
        incs.append({"key": f"{actor}|{fs[0]['key']}|{len(fs)}", "actor": actor, "severity": sev,
                     "title": fs[0]["rule"] if len(fs) == 1 else f"Multi-stage activity by {actor}",
                     "ips": sorted({e["ip"] for f in fs for e in f["evidence"] if e["ip"]}),
                     "chain": [{"i": f["evidence"][-1]["i"], "time": f["evidence"][-1]["time"], "rule": f["rule"], "severity": f["severity"], "desc": f["description"]} for f in fs],
                     "findings": fs, "timeline": [brief(e) for e in mine[-12:]], "baseline": baseline_text(s["events"], actor, first, by_ip)})
    incs.sort(key=lambda i: i["chain"][-1]["i"], reverse=True)
    return {"incidents": incs}

def incident_fallback(inc):
    steps = []
    for f in inc["findings"]:
        t = FALLBACK.get(f["rule"], GENERIC).split("Steps:")[-1].strip()
        if t not in steps: steps.append(t)
    return "Detections in order: " + " -> ".join(c["rule"] for c in inc["chain"]) + ".\nRecommended actions: " + " | ".join(steps)

class AdaptionChatModel:
    """Small LangChain-compatible adapter around the official Adaption SDK."""
    def __init__(self, client, model):
        self.client = client
        self.model = model

    def invoke(self, prompt):
        from langchain_core.messages import AIMessage

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            max_tokens=300,
        )
        content = response.choices[0].message.content
        if not content:
            raise RuntimeError("Adaption returned an empty response.")
        return AIMessage(content=content.strip())


def get_llm():
    if not USE_LLM or not os.environ.get("ADAPTION_API_KEY"):
        return None
    try:
        from adaption import Adaption
        client = Adaption(api_key=os.environ["ADAPTION_API_KEY"])
        return AdaptionChatModel(client, MODEL)
    except Exception:
        return None

def explain_incident(inc, llm):
    # Returns (text, source). The LLM sees the whole attack chain, the actor's normal behaviour and recent timeline.
    if llm:
        chain = "\n".join(f"{i}) [{c['severity']}] {c['rule']}: {c['desc']}" for i, c in enumerate(inc["chain"], 1))
        tl = "\n".join(f"{e['time']} {e['event']} {e['user']}({e['role']}) {e['ip']} {e['outcome']}" for e in inc["timeline"])
        prompt = ("You are a SOC analyst triaging an incident on a university portal. Use ONLY the facts below.\n"
                  f"Actor: {inc['actor']}  IPs: {', '.join(inc['ips'])}\nNormal behaviour: {inc['baseline']}\n"
                  f"Detections in order:\n{chain}\nRecent activity:\n{tl}\n\n"
                  "Answer in exactly this format:\nVERDICT: <True positive or Likely false positive> (confidence: high/medium/low)\n"
                  "ATTACK TYPE: <short name>\nWHAT HAPPENED: <2-3 sentences>\nACTIONS: 1) ... 2) ... 3) ...")
        try:
            return llm.invoke(prompt).content.strip(), "LLM (" + MODEL + ")"
        except Exception:
            pass
    return incident_fallback(inc), "rule-based fallback"

def explain_node(s):
    llm = get_llm()
    for inc in s["incidents"]:
        inc["analysis"], inc["source"] = explain_incident(inc, llm)
        if llm and inc["source"].startswith("rule"): llm = None   # API unavailable: stop retrying for this report
    return {"incidents": s["incidents"]}

def report_node(s):
    counts = {k: sum(i["severity"] == k for i in s["incidents"]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {"report": {"total_events": len(s["events"]), "bad_lines": s["bad_lines"], "counts": counts, "incidents": s["incidents"]}}

def build():
    g = StateGraph(State)
    for name, fn in [("parse", parse_node), ("detect", rules_node), ("correlate", correlate_node), ("explain", explain_node), ("report", report_node)]:
        g.add_node(name, fn)
    g.set_entry_point("parse")
    for a, b in [("parse", "detect"), ("detect", "correlate"), ("correlate", "explain"), ("explain", "report")]:
        g.add_edge(a, b)
    g.add_edge("report", END)
    return g.compile()

def analyze(raw_text):
    return build().invoke({"raw": raw_text})["report"]

def detect(raw_text):
    # Fast, LLM-free pass for the live monitor. Returns (incidents, total_events).
    s = parse_node({"raw": raw_text})
    s["findings"] = rules_node(s)["findings"]
    return correlate_node(s)["incidents"], len(s["events"])

if __name__ == "__main__":
    import sys
    print(json.dumps(analyze(open(sys.argv[1]).read()), indent=2))
