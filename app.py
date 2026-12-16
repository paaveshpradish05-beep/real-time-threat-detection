"""Real-Time Threat Detection System: log collector + detector + dashboard."""
import re, os, time, threading, sqlite3, json, ipaddress, urllib.request, urllib.parse
from collections import defaultdict, deque
from datetime import datetime
from flask import Flask, jsonify, render_template_string

LOG_FILE = os.environ.get("LOG_FILE", "auth.log")   # on Linux: /var/log/auth.log
FAIL_LIMIT = 5          # failures ...
WINDOW_SECONDS = 60     # ... within this many seconds = brute force
USER_LIMIT = 5          # different usernames within the window = guessing
BLOCKLIST = {"185.220.101.9"}   # known-bad IPs (use a real threat feed in production)

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)")
OK = re.compile(r"Accepted \w+ for (\S+) from ([\d.]+)")

state = {"events": deque(maxlen=200), "alerts": deque(maxlen=100),
         "stats": {"success": 0, "failed": 0}, "ips": defaultdict(int)}
recent = defaultdict(deque)       # ip -> timestamps of recent failures
users_tried = defaultdict(deque)  # ip -> (time, username) of recent failures
alerted = {}                      # (ip, kind) -> last alert time (avoid spam)
flagged = set()                   # IPs that triggered at least one alert

DB_FILE = os.environ.get("DB_FILE", "threats.db")
db_lock = threading.Lock()
db = sqlite3.connect(DB_FILE, check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, severity TEXT, type TEXT, ip TEXT, detail TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
db.commit()
progress = {}

def load_saved():
    """On startup, restore alerts, counters and the log position from the database."""
    with db_lock:
        rows = db.execute("SELECT ts, severity, type, ip, detail FROM alerts ORDER BY id DESC LIMIT 100").fetchall()
        state["total"] = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        flagged.update(r[0] for r in db.execute("SELECT DISTINCT ip FROM alerts"))
        saved = db.execute("SELECT value FROM meta WHERE key='progress'").fetchone()
    for ts, sev, kind, ip, detail in rows:            # newest first
        state["alerts"].append({"time": ts, "severity": sev, "type": kind, "ip": ip, "detail": detail})
    if saved:
        progress.update(json.loads(saved[0]))
        state["stats"]["success"] = progress.get("success", 0)
        state["stats"]["failed"] = progress.get("failed", 0)
        for ip, n in progress.get("ips", {}).items():
            state["ips"][ip] = n

def save_progress(offset):
    data = json.dumps({"offset": offset, **state["stats"], "ips": dict(state["ips"])})
    with db_lock:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('progress', ?)", (data,))
        db.commit()

# Country lookup: the three simulated attacker IPs use reserved/test addresses that no
# geolocation service knows, so they get fixed demo countries. Real IPs use a free API.
GEO_DEMO = {"203.0.113.45": "Russia", "198.51.100.77": "China", "185.220.101.9": "Germany"}
geo_cache = {}

def _lookup(ip):
    try:
        with urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=status,country", timeout=3) as r:
            geo_cache[ip] = json.load(r).get("country") or "Unknown"
    except Exception:
        geo_cache[ip] = "Unknown"

def geo(ip):
    """Return the country for an IP without ever blocking the dashboard."""
    if ip in geo_cache:
        return geo_cache[ip]
    if ip in GEO_DEMO:
        geo_cache[ip] = GEO_DEMO[ip]
    elif ipaddress.ip_address(ip).is_private:
        geo_cache[ip] = "Local network"
    else:
        geo_cache[ip] = ""        # placeholder so we start only one lookup per IP
        threading.Thread(target=_lookup, args=(ip,), daemon=True).start()
    return geo_cache[ip]

# Phone alerts via Telegram. Secrets come from environment variables, never from the code.
TG_TOKEN = os.environ.get("TELEGRAM_TOKEN")
TG_CHAT = os.environ.get("TELEGRAM_CHAT_ID")
TG_API = os.environ.get("TELEGRAM_API", "https://api.telegram.org")
NOTIFY_LEVELS = {"critical", "high"}

def _send(text):
    try:
        data = urllib.parse.urlencode({"chat_id": TG_CHAT, "text": text}).encode()
        urllib.request.urlopen(f"{TG_API}/bot{TG_TOKEN}/sendMessage", data=data, timeout=5).read()
    except Exception as e:
        print("Telegram alert failed:", e)

def notify(severity, kind, ip, detail):
    if not (TG_TOKEN and TG_CHAT) or severity not in NOTIFY_LEVELS:
        return
    country = geo(ip)
    text = f"[{severity.upper()}] {kind}\nIP: {ip}" + (f" ({country})" if country else "") + f"\n{detail}"
    threading.Thread(target=_send, args=(text,), daemon=True).start()   # never block detection

def short(ts):
    """Show only the time for today's alerts, the date too for older ones."""
    return ts[11:] if ts[:10] == datetime.now().strftime("%Y-%m-%d") else ts[5:16]

state["total"] = 0
load_saved()

def alert(severity, kind, ip, detail):
    if time.time() - alerted.get((ip, kind), 0) < WINDOW_SECONDS:
        return
    alerted[(ip, kind)] = time.time()
    flagged.add(ip)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    state["alerts"].appendleft({"time": ts, "severity": severity, "type": kind, "ip": ip, "detail": detail})
    state["total"] += 1
    with db_lock:
        db.execute("INSERT INTO alerts (ts, severity, type, ip, detail) VALUES (?,?,?,?,?)",
                   (ts, severity, kind, ip, detail))
        db.commit()
    notify(severity, kind, ip, detail)

def analyze(line):
    m = OK.search(line)
    if m:
        state["stats"]["success"] += 1
        state["events"].appendleft({"ok": True, "user": m[1], "ip": m[2]})
        return
    m = FAILED.search(line)
    if not m:
        return
    user, ip = m[1], m[2]
    now = time.time()
    state["stats"]["failed"] += 1
    state["ips"][ip] += 1
    state["events"].appendleft({"ok": False, "user": user, "ip": ip})
    q = recent[ip]; q.append(now)
    while q and now - q[0] > WINDOW_SECONDS: q.popleft()
    u = users_tried[ip]; u.append((now, user))
    while u and now - u[0][0] > WINDOW_SECONDS: u.popleft()
    distinct = {name for _, name in u}
    if ip in BLOCKLIST:
        alert("critical", "Blocklisted IP", ip, "Known malicious address is attacking")
    if len(q) >= FAIL_LIMIT:
        alert("high", "Brute force", ip, f"{len(q)} failed logins in {WINDOW_SECONDS}s")
    if len(distinct) >= USER_LIMIT:
        alert("medium", "Username guessing", ip, f"Tried {len(distinct)} different usernames in {WINDOW_SECONDS}s")

def tail():
    while not os.path.exists(LOG_FILE): time.sleep(1)
    with open(LOG_FILE) as f:
        offset = progress.get("offset", 0)       # continue where we stopped last time
        f.seek(offset if offset <= os.path.getsize(LOG_FILE) else 0)
        last_save = time.time()
        while True:                              # follow new lines live
            line = f.readline()
            if line: analyze(line)
            else: time.sleep(0.3)
            if time.time() - last_save > 5:
                save_progress(f.tell()); last_save = time.time()

app = Flask(__name__)

@app.route("/api/data")
def data():
    top = sorted(state["ips"].items(), key=lambda x: -x[1])[:6]
    return jsonify(stats=state["stats"], total=state["total"],
                   alerts=[dict(a, time=short(a["time"]), country=geo(a["ip"])) for a in list(state["alerts"])[:20]],
                   events=list(state["events"])[:12],
                   top=[{"ip": i, "count": c, "flagged": i in flagged, "country": geo(i)} for i, c in top])

PAGE = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Threat Monitor</title>
<style>
:root{--bg:#f3f5f7;--card:#fff;--ink:#16202a;--mute:#64707d;--line:#dde2e8;--crit:#b3261e;--high:#d9730d;--med:#b08900;--ok:#1f7a4d}
@media(prefers-color-scheme:dark){:root{--bg:#10151b;--card:#18202a;--ink:#e6ebf0;--mute:#8b97a4;--line:#2a3441;--crit:#ff6b60;--high:#ffa04d;--med:#e8c34a;--ok:#4fc58a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif;padding:24px;max-width:1100px;margin-inline:auto}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mute);margin:0 0 20px}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:16px}@media(max-width:800px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:16px}
h2{font-size:15px;margin:0 0 10px}.nums{display:flex;gap:24px}.nums b{font-size:28px;display:block}
.row{display:flex;gap:10px;align-items:baseline;padding:8px 0;border-top:1px solid var(--line)}.row:first-of-type{border-top:0}
.sev{font-weight:600;min-width:64px}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}
.t{color:var(--mute);font-variant-numeric:tabular-nums}.ip{font-family:ui-monospace,monospace}.ok{color:var(--ok)}.bad{color:var(--crit)}
.empty{color:var(--mute)}
</style></head><body>
<h1>Threat monitor</h1><p class=sub>Watching <span class=ip>{{f}}</span> live. Updates every 2 seconds.</p>
<div class=card><div class=nums><div><b id=nsucc>0</b>successful logins</div><div><b id=nfail class=bad>0</b>failed logins</div><div><b id=nalert>0</b>alerts recorded</div></div></div>
<div class=grid><div>
<div class=card><h2>Security alerts</h2><div id=alertlist></div></div>
<div class=card><h2>Recent login activity</h2><div id=eventlist></div></div></div>
<div><div class=card><h2>Most active source IPs</h2><div id=toplist></div></div></div></div>
<script>
const esc=s=>String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function tick(){try{const d=await (await fetch('/api/data')).json();
nsucc.textContent=d.stats.success;nfail.textContent=d.stats.failed;nalert.textContent=d.total;
alertlist.innerHTML=d.alerts.map(x=>`<div class=row><span class="sev ${x.severity}">${x.severity}</span><span class=t>${x.time}</span><span><b>${esc(x.type)}</b> from <span class=ip>${esc(x.ip)}</span>${x.country?' ('+esc(x.country)+')':''}<br><span class=t>${esc(x.detail)}</span></span></div>`).join('')||'<span class=empty>No threats detected yet.</span>';
eventlist.innerHTML=d.events.map(x=>`<div class=row><span class="${x.ok?'ok':'bad'}">${x.ok?'Success':'Failed'}</span><span>${esc(x.user)}</span><span class="ip t">${esc(x.ip)}</span></div>`).join('')||'<span class=empty>Waiting for log entries.</span>';
toplist.innerHTML=d.top.map(x=>`<div class=row><span class=ip>${esc(x.ip)}</span><span class=t>${x.country?esc(x.country)+', ':''}${x.count} failures</span><span class="${x.flagged?'bad':'ok'}">${x.flagged?'suspicious':'normal'}</span></div>`).join('')||'<span class=empty>No failed logins yet.</span>';
}catch(e){console.error(e)}}
tick();setInterval(tick,2000);
</script></body></html>"""

@app.route("/")
def index():
    return render_template_string(PAGE, f=LOG_FILE)

if __name__ == "__main__":
    threading.Thread(target=tail, daemon=True).start()
    print("Telegram alerts:", "ON" if (TG_TOKEN and TG_CHAT) else "off (set TELEGRAM_TOKEN and TELEGRAM_CHAT_ID to enable)")
    app.run(port=5000)
