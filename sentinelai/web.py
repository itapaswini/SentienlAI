"""SentinelAI web UI.  Run: python web.py   ->  http://127.0.0.1:5002"""
import json, os, queue, threading, time
from datetime import datetime, timezone, timedelta
try:
    from dotenv import load_dotenv; load_dotenv()
except ImportError:
    pass
from urllib.parse import urlsplit
from flask import Flask, request, render_template_string, jsonify, redirect
from werkzeug.middleware.proxy_fix import ProxyFix
from agent import analyze, detect, explain_incident, incident_fallback, get_llm, load_rules, save_rules, USE_LLM, MODEL
from db import fetch_logs
from normalize import normalize
from integrations import list_apps, create_app, ingest_events

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)   # keeps webhook URLs https behind Render's proxy
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024   # log uploads
MAX_WEBHOOK_BYTES = 128 * 1024
app.secret_key = os.environ.get("SECRET_KEY", "sentinelai-local-development-key")
SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_logs.jsonl")

HEAD = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelAI</title><style>:root{--bg:#F7EFF2;--panel:#FFFAFC;--panel2:#EFE1E8;--ink:#402D3D;--dim:#765C70;--line:#DECBD5;--hi:#A83E59;--med:#94601E;--ok:#47745F;--acc:#936580}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 'Inter',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;-webkit-font-smoothing:antialiased}
header.top{display:flex;flex-wrap:wrap;align-items:center;gap:6px 28px;padding:0 28px;min-height:62px;background:#F0E1E8;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:1.15rem;letter-spacing:-.02em}
.brand::before{content:"";width:24px;height:24px;border-radius:7px;background:linear-gradient(135deg,#B98298,#936580)}
header nav{display:flex;gap:4px;flex:1;flex-wrap:wrap}header nav a{color:var(--dim);text-decoration:none;padding:8px 14px;border-radius:8px;font-weight:600;font-size:.92rem}
header nav a:hover{background:var(--panel2);color:var(--ink)}
.model{color:var(--dim);font-size:.78rem;border:1px solid var(--line);padding:4px 12px;border-radius:99px}
main{max-width:1040px;margin:0 auto;padding:32px 24px}h1{font-size:1.6rem;font-weight:700;letter-spacing:-.02em;margin:0 0 4px}h3{margin:28px 0 4px}
.dim{color:var(--dim)}a{color:#80506F}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin:16px 0;box-shadow:0 8px 24px rgba(92,53,78,.08)}
.card:has(.tag.HIGH){border-left:4px solid var(--hi)}.card:has(.tag.MEDIUM){border-left:4px solid var(--med)}
button,.btn{background:#936580;color:#FFFFFF;border:0;border-radius:10px;padding:10px 18px;font:inherit;font-weight:700;cursor:pointer;margin:4px 8px 4px 0;text-decoration:none;display:inline-block}
button:hover,.btn:hover{filter:brightness(1.1)}button:focus-visible,input:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
input[type=file]{color:var(--dim);margin:8px 0}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{flex:1;min-width:130px;text-align:center;color:var(--dim);font-size:.85rem;text-transform:uppercase;letter-spacing:.06em}.stat b{font-size:2.4rem;display:block;color:var(--ink);letter-spacing:-.02em;line-height:1.2}
.tag{padding:2px 11px;border-radius:99px;font-size:.75rem;font-weight:800;letter-spacing:.04em;color:#111}.HIGH{background:var(--hi);color:#FFFFFF}.MEDIUM{background:var(--med);color:#FFFFFF}
pre{white-space:pre-wrap;background:#F3E8ED;border:1px solid var(--line);border-radius:10px;padding:12px;font:13px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-x:auto;color:#594353}
.ana{white-space:pre-wrap;background:var(--panel2);border-radius:10px;padding:12px 14px;margin:10px 0}details summary{cursor:pointer;color:var(--dim)}
table{width:100%;border-collapse:collapse;font-size:.88rem}th{text-align:left;padding:8px 10px;color:var(--dim);font-size:.72rem;letter-spacing:.07em;text-transform:uppercase;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid #E7D8E0}tr:hover td{background:#F5E9EF}tr.sus td{background:rgba(168,62,89,.10);color:#8D304B;font-weight:600}.wrap{overflow-x:auto}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--ok);margin-right:8px;box-shadow:0 0 8px var(--ok)}
.NEW{background:#E8D3DF;color:#594353;margin-left:8px}.card.new{border-color:var(--hi)}
@media (prefers-reduced-motion:no-preference){.dot{animation:p 1.4s infinite}.card.new{animation:fl 1.6s 2}}
@keyframes p{50%{opacity:.3}}@keyframes fl{50%{background:#F4DCE4}}
@media (max-width:640px){main{padding:20px 14px}header.top{padding:8px 14px}}
.CRITICAL{background:#9C2549;color:#fff}.LOW{background:#765C83;color:#fff}
.card:has(.tag.CRITICAL){border-left:4px solid #9C2549;box-shadow:0 0 0 1px rgba(156,37,73,.25),0 8px 24px rgba(92,53,78,.08)}.card:has(.tag.LOW){border-left:4px solid #765C83}
.chain{list-style:none;margin:10px 0;padding:0}.chain li{display:flex;gap:10px;align-items:baseline;padding:6px 0;border-bottom:1px solid #E7D8E0;font-size:.9rem}
.chain time{color:var(--dim);font:12px ui-monospace,monospace;min-width:62px}
.row{display:flex;flex-wrap:wrap;gap:12px;align-items:end}.row label{font-size:.78rem;color:var(--dim);display:block;margin-bottom:3px}
input[type=text],input[type=number],select{background:#F7EFF2;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font:inherit}
.off td{opacity:.45}td form{display:inline}td button{margin:0 4px 0 0;padding:5px 12px;font-size:.8rem}
</style></head><body><header class="top"><div class="brand">SentinelAI</div><nav><a href="/live">Live monitor</a><a href="/">Analyze</a><a href="/rules">Rules</a><a href="/applications">Applications</a><a href="/logs">Raw logs</a></nav><span class="model">AI model: {{ model }}</span></header><main>"""

RENDER_JS = r"""
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function short(t){return t?new Date(t).toLocaleTimeString('en-IN',{timeZone:'Asia/Kolkata',hour12:false}):''}
function renderIncidents(box,list,seen,first){
 box.replaceChildren();
 if(!list.length){box.appendChild(el('div','card','All quiet. No suspicious activity detected.'));return}
 list.forEach(f=>{
  const isNew=!first&&!seen.has(f.key);seen.add(f.key);
  const c=el('div','card'+(isNew?' new':''));
  c.append(el('span','tag '+f.severity,f.severity),' ',el('b','',f.title));
  if(isNew)c.append(el('span','tag NEW','NEW'));
  c.append(el('p','dim','Actor: '+f.actor+(f.ips.length?'   |   IP: '+f.ips.join(', '):'')));
  const ul=el('ul','chain');
  f.chain.forEach(s=>{const li=el('li');li.append(el('time','',short(s.time)),el('span','tag '+s.severity,s.severity),el('span','',s.rule+': '+s.desc));ul.appendChild(li)});
  c.appendChild(ul);
  c.append(el('div','ana',f.analysis),el('p','dim','Analysis by: '+f.source+(f.pending?' (AI is preparing a fuller analysis...)':'')));
  const d=el('details');
  d.append(el('summary','','Activity timeline ('+f.timeline.length+' events)'),el('pre','',f.timeline.map(e=>short(e.time)+'  '+e.event+'  '+e.user+'('+e.role+')  '+e.ip+'  '+e.outcome).join('\n')));
  c.appendChild(d);box.appendChild(c)})}
"""

STATS = """<div class="card stats"><div class="stat"><b id="c_crit" style="color:#9C2549">0</b>critical</div><div class="stat"><b id="c_hi" style="color:var(--hi)">0</b>high</div>
<div class="stat"><b id="c_med" style="color:var(--med)">0</b>medium</div><div class="stat"><b id="c_low" style="color:var(--dim)">0</b>low</div></div>"""
SET_COUNTS = "const k=c=>document.getElementById(c);function setCounts(n){k('c_crit').textContent=n.CRITICAL;k('c_hi').textContent=n.HIGH;k('c_med').textContent=n.MEDIUM;k('c_low').textContent=n.LOW}"

INDEX = HEAD + """
<h1>Threat analysis</h1><p class="dim">Detection rules, behaviour baselines and the configured AI model turns raw audit logs into incident reports.</p>
<form class="card" method="post" enctype="multipart/form-data">
  <b>Analyze the portal's audit logs</b><br>
  <button name="src" value="live">Analyze live portal logs</button>
  <button name="src" value="sample">Analyze sample logs</button><br><br>
  <label for="f" class="dim">Or upload a log file (JSON, CSV, web access log or SSH auth log)</label><br><input id="f" type="file" name="logfile">
  <button name="src" value="upload">Analyze upload</button>
</form>
{% if error %}<div class="card">{{ error }}</div>{% endif %}
{% if r %}<p class="dim">Source: {{ src_name }} &middot; {{ r.total_events }} events{% if skipped %} &middot; <b>{{ skipped }} entries could not be read</b>{% endif %}</p>""" + STATS + """<div id="alerts"></div>
<script>const REPORT={{ r|tojson }};""" + RENDER_JS + SET_COUNTS + """
setCounts(REPORT.counts);renderIncidents(k('alerts'),REPORT.incidents,new Set(),true);</script>{% endif %}
</main></body></html>"""

LOGS = HEAD + """
<h1>Raw audit logs</h1>
<p class="dim">Source: {{ src_name }}. Newest first. Red rows = a student account changing records.</p>
{% if error %}<div class="card">{{ error }}</div>{% else %}
<div class="card wrap"><table><tr><th>Time (UTC)</th><th>Event</th><th>User</th><th>Role</th><th>IP</th><th>Outcome</th><th>Details</th></tr>
{% for e in events %}<tr class="{{ 'sus' if e.eventName=='UpdateRecord' and e.userIdentity.role=='student' else '' }}">
<td>{{ e.eventTime }}</td><td>{{ e.eventName }}</td><td>{{ e.userIdentity.user }}</td><td>{{ e.userIdentity.role }}</td>
<td>{{ e.sourceIPAddress }}</td><td>{{ e.outcome }}</td><td>{{ e.requestParameters.target or e.requestParameters.reason or e.requestParameters.path or '' }}</td></tr>{% endfor %}
</table></div>{% endif %}</main></body></html>"""

LIVE = HEAD + """
<h1>Live monitor</h1><p class="dim">Watches the portal's audit log, learns each user's normal behaviour, and groups related alerts into incidents.</p>
<div class="card"><span class="dot"></span><b>LIVE</b> <span class="dim" id="status">connecting...</span></div>""" + STATS + """
<div id="alerts"></div>
<h3>Latest activity</h3><div class="card wrap"><table id="recent"></table></div>
<script>""" + RENDER_JS + SET_COUNTS + """
const seen=new Set();let first=true,busy=false;
async function tick(){
 if(busy)return;busy=true;
 try{
  const r=await(await fetch('/api/live')).json();
  if(r.error){k('status').textContent=r.error;return}
  k('status').textContent='checked '+r.checked+' | '+r.total+' events | '+r.source;
  setCounts(r.counts);renderIncidents(k('alerts'),r.incidents,seen,first);first=false;
  const t=k('recent');t.replaceChildren();
  const h=el('tr');['Time','Event','User','Role','IP','Outcome'].forEach(x=>h.appendChild(el('th','',x)));t.appendChild(h);
  r.recent.forEach(e=>{const tr=el('tr',(e.event==='UpdateRecord'&&e.role==='student')?'sus':'');
  [e.time?new Date(e.time).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',hour12:false}):'',e.event,e.user,e.role,e.ip,e.outcome].forEach(x=>tr.appendChild(el('td','',x)));t.appendChild(tr)});
 }catch(err){k('status').textContent='waiting for server...'}finally{busy=false}
}
tick();setInterval(tick,4000);
</script></main></body></html>"""

RULES = HEAD + """
<h1>Detection rules</h1><p class="dim">Add or switch off rules while SentinelAI is running. The live monitor applies changes within seconds. Built-in rules (marks tampering, brute force, injection, probing...) and learned behaviour (unfamiliar IPs, bursts) always run.</p>
<div class="card wrap"><table><tr><th>Rule</th><th>Event</th><th>Role</th><th>Outcome</th><th>Trigger</th><th>Severity</th><th></th></tr>
{% for r in rules %}<tr class="{{ '' if r.enabled else 'off' }}"><td>{{ r.name }}</td><td>{{ r.event }}</td><td>{{ r.role or 'any' }}</td><td>{{ r.outcome or 'any' }}</td>
<td>{{ r.count }} in {{ r.window_min }} min</td><td>{{ r.severity }}</td>
<td><form method="post" action="/rules/toggle/{{ loop.index0 }}"><button>{{ 'Turn off' if r.enabled else 'Turn on' }}</button></form>
<form method="post" action="/rules/delete/{{ loop.index0 }}"><button>Delete</button></form></td></tr>
{% else %}<tr><td colspan="7" class="dim">No custom rules yet.</td></tr>{% endfor %}</table></div>
<form class="card" method="post" action="/rules/add"><b>Add a rule</b>
<div class="row" style="margin-top:10px">
<div><label for="n">Name</label><input id="n" type="text" name="name" required placeholder="e.g. Admin page hammering"></div>
<div><label for="e">Event</label><select id="e" name="event">{% for ev in events %}<option>{{ ev }}</option>{% endfor %}</select></div>
<div><label for="ro">Role</label><select id="ro" name="role"><option value="">any</option><option>student</option><option>admin</option><option>none</option></select></div>
<div><label for="o">Outcome</label><select id="o" name="outcome"><option value="">any</option><option>Success</option><option>Failure</option></select></div>
<div><label for="c">Count</label><input id="c" type="number" name="count" value="3" min="1" style="width:80px"></div>
<div><label for="w">Within (min)</label><input id="w" type="number" name="window_min" value="10" min="1" style="width:90px"></div>
<div><label for="s">Severity</label><select id="s" name="severity"><option>LOW</option><option selected>MEDIUM</option><option>HIGH</option></select></div>
<button>Add rule</button></div></form></main></body></html>"""


APPLICATIONS = HEAD + """
<h1>Connected applications</h1>
<p class="dim">Register an application URL, then connect its authorized audit events using the per-application webhook token. A URL identifies an application; it does not grant access to private logs or user activity.</p>
{% if error %}<div class="card">{{ error }}</div>{% endif %}
{% if created_app %}
<div class="card">
  <b>Application registered: {{ created_app.name }}</b>
  <p class="dim">Copy this token now. It is shown only once.</p>
  <pre>{{ webhook_token }}</pre>
  <b>Webhook endpoint</b>
  <pre>{{ webhook_url }}</pre>
  <b>Example request</b>
  <pre>POST {{ webhook_url }}
X-Sentinel-Token: {{ webhook_token }}
Content-Type: application/json

{"events":[{"eventName":"ConsoleLogin","eventTime":"2026-12-15T10:00:00Z","userIdentity":{"user":"demo-user","role":"student"},"sourceIPAddress":"203.0.113.10","outcome":"Failure","requestParameters":{}}]}</pre>
</div>
{% endif %}
<form class="card" method="post">
  <b>Register application</b>
  <div class="row" style="margin-top:10px">
    <div><label for="appname">Application name</label><input id="appname" name="name" type="text" required maxlength="80" placeholder="My application"></div>
    <div style="min-width:280px;flex:1"><label for="appurl">Application URL</label><input id="appurl" name="url" type="text" required placeholder="https://example.com" style="width:100%"></div>
    <button type="submit">Register application</button>
  </div>
</form>
<div class="card wrap"><table><tr><th>Application</th><th>URL</th><th>Events received</th><th>Last event</th></tr>
{% for a in apps %}<tr><td>{{ a.name }}</td><td><a href="{{ a.url }}" target="_blank" rel="noopener noreferrer">{{ a.url }}</a></td><td>{{ a.event_count or 0 }}</td><td>{{ a.last_event_at or 'Waiting for events' }}</td></tr>
{% else %}<tr><td colspan="4" class="dim">No external applications registered yet.</td></tr>{% endfor %}
</table></div>
<div class="card"><b>Campus Connect</b><p class="dim">Built-in demonstration integration. SentinelAI reads its audit log database directly. Use the Campus Connect demo to generate real security events.</p></div>
</main></body></html>"""

EVENT_NAMES = ["ConsoleLogin", "ConsoleLogout", "ViewOwnRecord", "ViewFees", "ViewTimetable", "ViewAssignments", "ChangePassword",
               "UpdateRecord", "ViewAllRecords", "PostNotice", "DownloadLogs", "AccessDenied", "AccountLocked"]


def parse_events(raw):
    """Valid events only, oldest first (campus and webhook logs arrive as two separate blocks)."""
    events = []
    for line in raw.splitlines():
        try: e = json.loads(line)
        except (ValueError, RecursionError): continue
        if not isinstance(e, dict): continue
        if not isinstance(e.get("userIdentity"), dict): e["userIdentity"] = {}
        if not isinstance(e.get("requestParameters"), dict): e["requestParameters"] = {}
        e["userIdentity"].setdefault("user", "anonymous")
        e["userIdentity"].setdefault("role", "none")
        for k in ("eventTime", "eventName"): e[k] = str(e.get(k) or "")
        p = e["requestParameters"]
        for k in ("old", "new"):   # must be {subject: [marks, attendance]}
            if k in p:
                v = p[k] if isinstance(p[k], dict) else {}
                p[k] = {s: x for s, x in v.items() if isinstance(x, list) and len(x) >= 2}
        if "path" in p: p["path"] = str(p["path"])
        events.append(e)
    events.sort(key=lambda e: e["eventTime"])
    return events


def clean_log(events):
    return "\n".join(json.dumps(e) for e in events)


@app.before_request
def block_cross_site_posts():
    # Stops other websites from submitting forms here. Webhooks are protected by their token instead.
    origin = request.headers.get("Origin")
    if request.method == "POST" and request.endpoint != "application_webhook" and origin:
        if urlsplit(origin).netloc != request.host:
            return "Cross-site request blocked.", 403


@app.errorhandler(413)
def too_large(_):
    return "That file or request is too large (limit: 5 MB for uploads, 128 KB for webhooks).", 413


@app.route("/applications", methods=["GET", "POST"])
def applications_page():
    error = None
    created_app = webhook_token = None
    if request.method == "POST":
        try:
            created_app, webhook_token = create_app(request.form.get("name"), request.form.get("url"))
        except ValueError as ex:
            error = str(ex)
    return render_template_string(
        APPLICATIONS,
        apps=list_apps(),
        error=error,
        created_app=created_app,
        webhook_token=webhook_token,
        webhook_url=request.url_root.rstrip("/") + "/api/webhooks/" + created_app["id"] if created_app else "",
        model=MODEL,
    )


@app.route("/api/integrations", methods=["GET", "POST"])
def api_integrations():
    if request.method == "GET":
        return jsonify(applications=list_apps())
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("name", "url")):
        return jsonify(error='Send a JSON object with text fields "name" and "url".'), 400
    try:
        created, token = create_app(data.get("name"), data.get("url"))
        return jsonify(application=created, webhook_token=token), 201
    except ValueError as ex:
        return jsonify(error=str(ex)), 400


@app.route("/api/webhooks/<app_id>", methods=["POST"])
def application_webhook(app_id):
    if (request.content_length or 0) > MAX_WEBHOOK_BYTES:
        return jsonify(error="Payload too large."), 413
    data = request.get_json(silent=True)
    if isinstance(data, list):
        events = data
    elif isinstance(data, dict):
        events = data.get("events")
    else:
        events = None
    token = request.headers.get("X-Sentinel-Token", "")
    try:
        ok, result = ingest_events(app_id, token, events)
        if not ok:
            return jsonify(error=result), 401 if result == "Invalid integration token." else 404
        return jsonify(status="accepted", accepted=result), 202
    except ValueError as ex:
        return jsonify(error=str(ex)), 400


@app.route("/", methods=["GET", "POST"])
def index():
    r = error = source = None
    skipped = 0
    if request.method == "POST":
        src, raw = request.form.get("src"), None
        if src == "upload":
            f = request.files.get("logfile")
            raw, source = (f.read().decode("utf-8", "ignore"), "uploaded file") if f and f.filename else (None, None)
            error = None if raw else "Pick a file first."
        elif src == "sample":
            with open(SAMPLE, encoding="utf-8") as sample:
                raw, source = sample.read(), "sample_logs.jsonl"
        else:
            raw, source = fetch_logs()
            if raw is None: error, source = source, None
            elif not raw.strip(): error = "The log is empty. Use the portal first."
        if raw and raw.strip():
            events, skipped = normalize(raw)
            events = parse_events(clean_log(events))
            if not events:
                error = ("Could not recognise this log format. Supported: JSON, CSV with a header row, "
                         "Apache/Nginx access logs and Linux SSH auth logs.")
            else:
                r = analyze(clean_log(events))
        elif raw is not None and not error:
            error = "The log is empty."
    return render_template_string(INDEX, r=r, error=error, src_name=source, skipped=skipped, model=MODEL)

@app.route("/logs")
def logs():
    raw, source = fetch_logs()
    if raw is None:
        return render_template_string(LOGS, error=source, src_name="", events=[], model=MODEL)
    events = parse_events(raw)
    return render_template_string(LOGS, error=None, src_name=source, events=events[::-1][:150], model=MODEL)

@app.route("/rules")
def rules_page():
    return render_template_string(RULES, rules=load_rules(), events=EVENT_NAMES, model=MODEL)

@app.route("/rules/add", methods=["POST"])
def rules_add():
    f = request.form
    try: count, win = max(1, int(f.get("count", 3))), max(1, int(f.get("window_min", 10)))
    except ValueError: return redirect("/rules")
    if f.get("name", "").strip() and f.get("event") in EVENT_NAMES:
        rules = load_rules()
        rules.append({"name": f["name"].strip()[:60], "enabled": True, "severity": f.get("severity", "MEDIUM") if f.get("severity") in ("LOW", "MEDIUM", "HIGH") else "MEDIUM",
                      "event": f["event"], "role": f.get("role", ""), "outcome": f.get("outcome", ""), "count": count, "window_min": win})
        save_rules(rules)
    return redirect("/rules")

@app.route("/rules/toggle/<int:i>", methods=["POST"])
def rules_toggle(i):
    rules = load_rules()
    if 0 <= i < len(rules): rules[i]["enabled"] = not rules[i].get("enabled", True); save_rules(rules)
    return redirect("/rules")

@app.route("/rules/delete/<int:i>", methods=["POST"])
def rules_delete(i):
    rules = load_rules()
    if 0 <= i < len(rules): rules.pop(i); save_rules(rules)
    return redirect("/rules")

@app.route("/live")
def live():
    return render_template_string(LIVE, model=MODEL)

CACHE, QUEUED, JOBS, _lock, _started = {}, set(), queue.Queue(), threading.Lock(), []

def _worker():
    llm = get_llm()
    while True:
        inc = JOBS.get()
        try:
            CACHE[inc["key"]] = explain_incident(inc, llm)
        except Exception:   # one bad incident must not kill the only worker thread
            app.logger.exception("Could not explain incident")
            CACHE[inc["key"]] = (incident_fallback(inc), "rule-based fallback")

@app.route("/api/live")
def api_live():
    raw, source = fetch_logs()
    if raw is None:
        return jsonify(error=source)
    events = parse_events(raw)
    incidents, total = detect(clean_log(events))
    for inc in incidents:
        k = inc["key"]
        if k in CACHE:
            inc["analysis"], inc["source"] = CACHE[k]; inc["pending"] = False
        else:   # show the rule-based summary instantly, let the configured AI model fill in a fuller analysis
            inc["analysis"], inc["source"] = incident_fallback(inc), "rule-based (instant)"; inc["pending"] = USE_LLM
            if USE_LLM and k not in QUEUED:
                with _lock:
                    if not _started:
                        threading.Thread(target=_worker, daemon=True).start(); _started.append(1)
                    if k not in QUEUED:   # re-check inside the lock: two tabs can poll at once
                        QUEUED.add(k); JOBS.put(dict(inc))
    recent = [{"time": e["eventTime"], "event": e["eventName"], "user": e["userIdentity"]["user"], "role": e["userIdentity"]["role"],
               "ip": e.get("sourceIPAddress"), "outcome": e.get("outcome")} for e in events[-12:][::-1]]
    counts = {s: sum(i["severity"] == s for i in incidents) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return jsonify(total=total, counts=counts, incidents=incidents, recent=recent, source=source, checked=datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%H:%M:%S"))
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=int(os.environ.get("SENTINEL_PORT", 5002)))