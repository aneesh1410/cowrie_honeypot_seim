"""Cowrie SIEM honeypot dashboard with GeoIP2/ip-api map coordinates and VirusTotal lookups.

  pip install flask
  # Optional offline GeoIP2: pip install geoip2
  COWRIE_LOG=/path/to/cowrie.json GEOIP_DB=/path/to/GeoLite2-City.mmdb VT_API_KEY=your_key python app.py
"""
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict, deque

from flask import Flask, jsonify, request, send_from_directory

LOG_PATH = os.environ.get("COWRIE_LOG", "var/log/cowrie/cowrie.json")
GEOIP_DB = os.environ.get("GEOIP_DB", "").strip()
VT_KEY = os.environ.get("VT_API_KEY", "").strip()
VT_URL = "https://www.virustotal.com/api/v3/files/"
GEO_URL = "http://ip-api.com/batch?fields=status,country,countryCode,regionName,city,lat,lon,isp,query"
MAX_EVENTS = 5000
URL_RE = re.compile(r"https?://[^\s;|&\"'<>]+")

geo_reader = None
if GEOIP_DB and os.path.exists(GEOIP_DB):
    try:
        import geoip2.database
        geo_reader = geoip2.database.Reader(GEOIP_DB)
        print(f"Loaded offline GeoIP2 database: {GEOIP_DB}")
    except Exception as exc:
        print(f"Could not load GEOIP_DB ({exc}); falling back to ip-api.com")

app = Flask(__name__)
lock = threading.Lock()

events = deque(maxlen=MAX_EVENTS)
sessions, files, geo = {}, {}, {}
geo_pending = set()
ips, users, passwords, creds, commands, clients, urls, protocols = (Counter() for _ in range(8))
per_minute, login_minute, totals = Counter(), Counter(), Counter()
minute_ips = defaultdict(set)
minute_country = defaultdict(Counter)
url_seen, sensors = set(), set()
next_id, latest_ts = 1, ""

KINDS = {
    "cowrie.session.connect": "connect",
    "cowrie.session.closed": "closed",
    "cowrie.login.success": "login_ok",
    "cowrie.login.failed": "login_fail",
    "cowrie.command.input": "command",
    "cowrie.command.failed": "command",
    "cowrie.client.version": "client",
    "cowrie.session.file_download": "file",
    "cowrie.session.file_upload": "file",
}


def http_json(url, data=None, headers=None, timeout=15):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers or {})
    if body:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def note_url(sid, u):
    if (sid, u) not in url_seen:
        url_seen.add((sid, u))
        urls[u] += 1


def queue_geo(ip):
    if not ip or ip in geo or ip in geo_pending:
        return
    try:
        if not ipaddress.ip_address(ip).is_global:
            geo[ip] = {"cc": "--", "country": "Private network", "city": "", "isp": "", "lat": None, "lon": None}
            return
    except ValueError:
        return

    if geo_reader:
        try:
            r = geo_reader.city(ip)
            geo[ip] = {
                "cc": r.country.iso_code or "??",
                "country": r.country.name or "Unknown",
                "city": r.city.name or "",
                "isp": "",
                "lat": r.location.latitude,
                "lon": r.location.longitude,
            }
            return
        except Exception:
            geo[ip] = {"cc": "??", "country": "Unknown", "city": "", "isp": "", "lat": None, "lon": None}
            return

    geo_pending.add(ip)


def ingest(line):
    global next_id, latest_ts
    try:
        e = json.loads(line)
    except ValueError:
        return
    eid = e.get("eventid", "")
    sid = e.get("session", "?")
    ip = e.get("src_ip", "")
    ts = e.get("timestamp", "")
    kind = KINDS.get(eid, "other")

    with lock:
        s = sessions.setdefault(sid, {
            "session": sid, "src_ip": ip, "start": ts, "duration_ms": None, "client": "",
            "protocol": e.get("protocol", "ssh"), "dst_port": e.get("dst_port", 2222),
            "logins": 0, "success": False, "commands": [], "cmd_ts": [], "open": True
        })
        if e.get("sensor"):
            sensors.add(e["sensor"])
        if ts:
            mkey = ts[:16]
            per_minute[mkey] += 1
            if ip:
                minute_ips[mkey].add(ip)
                g = geo.get(ip)
                if g and g.get("country") and g["cc"] not in ("--", "??"):
                    minute_country[mkey][g["country"]] += 1
            latest_ts = max(latest_ts, ts)

        if kind == "connect":
            totals["sessions"] += 1
            ips[ip] += 1
            proto = f"{e.get('protocol', 'ssh').upper()}:{e.get('dst_port', 2222)}"
            s["protocol"] = proto
            protocols[proto] += 1
            queue_geo(ip)
        elif kind == "closed":
            s["open"], s["duration_ms"] = False, e.get("duration_ms")
        elif eid == "cowrie.client.version":
            s["client"] = e.get("version", "")
            clients[s["client"]] += 1
        elif kind in ("login_ok", "login_fail"):
            totals["logins"] += 1
            s["logins"] += 1
            login_minute[ts[:16]] += 1
            u, p = e.get("username", ""), e.get("password", "")
            users[u] += 1
            passwords[p] += 1
            creds[f"{u} / {p}"] += 1
            if kind == "login_ok":
                totals["login_ok"] += 1
                s["success"] = True
        elif eid == "cowrie.command.input":
            totals["commands"] += 1
            cmd = e.get("input", "")
            s["commands"].append(cmd)
            s["cmd_ts"].append(ts)
            commands[cmd] += 1
            for u in URL_RE.findall(cmd):
                note_url(sid, u)
        elif kind == "file":
            sha = e.get("shasum")
            if sha:
                f = files.setdefault(sha, {
                    "sha": sha, "urls": [], "names": [], "count": 0, "ips": set(),
                    "sessions": set(), "first": ts, "last": ts, "source": "", "vt": None
                })
                f["count"] += 1
                f["last"] = ts
                f["ips"].add(ip)
                f["sessions"].add(sid)
                f["source"] = "upload" if eid.endswith("upload") else "download"
                name = e.get("filename") or e.get("destfile")
                if name and name not in f["names"]:
                    f["names"].append(name)
                if e.get("url") and e["url"] not in f["urls"]:
                    f["urls"].append(e["url"])

        if e.get("url") and eid.startswith("cowrie.session.file_download"):
            note_url(sid, e["url"])
        events.append({
            "id": next_id, "ts": ts, "kind": kind, "eventid": eid,
            "session": sid, "src_ip": ip, "message": e.get("message", "")
        })
        next_id += 1


# ---------- background workers ----------
def tail_forever():
    f, inode, buf = None, None, ""
    while True:
        try:
            st = os.stat(LOG_PATH)
            if f is None or st.st_ino != inode or st.st_size < f.tell():
                if f:
                    f.close()
                f, inode, buf = open(LOG_PATH, encoding="utf-8", errors="replace"), st.st_ino, ""
        except FileNotFoundError:
            time.sleep(2)
            continue
        chunk = f.read()
        if not chunk:
            time.sleep(0.5)
            continue
        *lines, buf = (buf + chunk).split("\n")
        for line in lines:
            if line.strip():
                ingest(line)


def geo_worker():
    while True:
        with lock:
            batch = list(geo_pending)[:100]
        if not batch:
            time.sleep(2)
            continue
        try:
            res = http_json(GEO_URL, data=batch)
            with lock:
                for r in res:
                    ip = r.get("query")
                    ok = r.get("status") == "success"
                    geo[ip] = {
                        "cc": r["countryCode"],
                        "country": r["country"],
                        "city": r.get("city", ""),
                        "isp": r.get("isp", ""),
                        "lat": r.get("lat"),
                        "lon": r.get("lon"),
                    } if ok else {"cc": "??", "country": "Unknown", "city": "", "isp": "", "lat": None, "lon": None}
                    geo_pending.discard(ip)
        except Exception:
            time.sleep(30)
        time.sleep(5)


def parse_vt(j):
    a = j["data"]["attributes"]
    return {
        "state": "found",
        "stats": a.get("last_analysis_stats", {}),
        "label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label", ""),
        "type": a.get("type_description", ""),
        "name": a.get("meaningful_name", ""),
        "size": a.get("size"),
        "first_submitted": a.get("first_submission_date"),
    }


def vt_worker():
    while True:
        now = time.time()
        with lock:
            sha = next((h for h, f in files.items()
                        if f["vt"] is None or (f["vt"].get("retry") and f["vt"]["retry"] < now)), None)
        if not sha or not VT_KEY:
            time.sleep(3)
            continue
        try:
            res = parse_vt(http_json(VT_URL + sha, headers={"x-apikey": VT_KEY}))
        except urllib.error.HTTPError as err:
            if err.code == 429:
                time.sleep(60)
                continue
            res = ({"state": "unknown", "retry": now + 3600} if err.code == 404
                   else {"state": "error", "msg": f"VirusTotal returned HTTP {err.code}", "retry": now + 600})
        except Exception as err:
            res = {"state": "error", "msg": str(err), "retry": now + 600}
        with lock:
            files[sha]["vt"] = res
        time.sleep(16)


# ---------- API ----------
def top(counter, n=10):
    return [{"name": k, "count": v} for k, v in counter.most_common(n)]


def where(ip):
    return geo.get(ip) or {"cc": "", "country": "", "city": "", "isp": "", "lat": None, "lon": None}


def timeline(minutes=60):
    if not latest_ts:
        return []
    end = time.mktime(time.strptime(latest_ts[:16], "%Y-%m-%dT%H:%M"))
    out = []
    for i in range(minutes - 1, -1, -1):
        key = time.strftime("%Y-%m-%dT%H:%M", time.localtime(end - i * 60))
        out.append({
            "t": key[11:],
            "events": per_minute.get(key, 0),
            "logins": login_minute.get(key, 0),
            "unique_ips": len(minute_ips.get(key, ())),
        })
    return out


def country_table():
    rows = {}
    for s in sessions.values():
        g = where(s["src_ip"])
        key = g["cc"] or "??"
        r = rows.setdefault(key, {
            "cc": key, "country": g["country"] or "Looking up…",
            "sessions": 0, "ips": set(), "logins": 0, "success": 0, "protos": Counter()
        })
        r["sessions"] += 1
        r["ips"].add(s["src_ip"])
        r["logins"] += s["logins"]
        r["success"] += 1 if s["success"] else 0
        r["protos"][s.get("protocol", "SSH:2222")] += 1
    out = sorted(rows.values(), key=lambda r: r["sessions"], reverse=True)
    return [{
        "cc": r["cc"], "country": r["country"], "sessions": r["sessions"],
        "ips": len(r["ips"]), "logins": r["logins"], "success": r["success"],
        "protos": dict(r["protos"])
    } for r in out]


def map_points():
    clusters = {}
    for ip, count in ips.items():
        g = geo.get(ip)
        if not g or g.get("lat") is None or g.get("lon") is None:
            continue
        # Group nearby coordinates (~11km grid) to keep map crisp under heavy scans
        key = (round(g["lat"], 1), round(g["lon"], 1))
        c = clusters.setdefault(key, {
            "lat": g["lat"], "lon": g["lon"], "cc": g["cc"],
            "country": g["country"], "city": g["city"], "count": 0, "ips": 0
        })
        c["count"] += count
        c["ips"] += 1
    return sorted(clusters.values(), key=lambda x: x["count"], reverse=True)[:250]


def file_rows():
    return [{
        "sha": f["sha"], "urls": f["urls"], "names": f["names"], "count": f["count"],
        "ips": len(f["ips"]), "sessions": len(f["sessions"]), "first": f["first"],
        "last": f["last"], "source": f["source"], "vt": f["vt"]
    } for f in sorted(files.values(), key=lambda f: f["last"], reverse=True)[:50]]


@app.route("/")
def index():
    for d in ("templates", "."):
        if os.path.exists(os.path.join(app.root_path, d, "index.html")):
            return send_from_directory(os.path.join(app.root_path, d), "index.html")
    return f"index.html not found in {app.root_path} or its templates/ folder", 404


@app.route("/api/state")
def state():
    after = request.args.get("after", 0, type=int)
    with lock:
        new = list(events)[-100:] if after <= 0 else [e for e in events if e["id"] > after][-200:]
        new = [dict(e, cc=where(e["src_ip"])["cc"]) for e in new]
        recent = sorted(sessions.values(), key=lambda s: s["start"], reverse=True)[:20]
        ok = sorted((s for s in sessions.values() if s["success"]), key=lambda s: s["start"], reverse=True)[:10]
        logged_in = [{
            "session": s["session"], "src_ip": s["src_ip"], "start": s["start"],
            "duration_ms": s["duration_ms"], "open": s["open"], "client": s["client"],
            "total": len(s["commands"]),
            "commands": [{"ts": t, "cmd": c} for t, c in zip(s["cmd_ts"][-200:], s["commands"][-200:])],
            **{k: where(s["src_ip"])[k] for k in ("cc", "country", "city")},
        } for s in ok]
        countries = country_table()
        flagged = sum(1 for f in files.values() if f["vt"] and f["vt"].get("state") == "found"
                      and f["vt"]["stats"].get("malicious", 0) > 0)
        return jsonify({
            "log_path": LOG_PATH, "sensors": sorted(sensors), "latest": latest_ts,
            "vt_enabled": bool(VT_KEY), "geo_pending": len(geo_pending),
            "totals": {
                "sessions": totals["sessions"],
                "open": sum(1 for s in sessions.values() if s["open"]),
                "unique_ips": len(ips),
                "countries": len([c for c in countries if c["cc"] not in ("--", "??")]),
                "logins": totals["logins"],
                "login_ok": totals["login_ok"],
                "commands": totals["commands"],
                "samples": len(files),
                "flagged": flagged,
            },
            "top": {
                "users": top(users, 10),
                "passwords": top(passwords, 10),
                "creds": top(creds, 10),
                "commands": top(commands, 10),
                "clients": top(clients, 10),
                "protocols": top(protocols, 10),
            },
            "countries": countries[:15],
            "map_points": map_points(),
            "attackers": [dict(ip=ip, sessions=n, **where(ip)) for ip, n in ips.most_common(15)],
            "files": file_rows(),
            "urls": top(urls, 15),
            "timeline": timeline(),
            "logged_in": logged_in,
            "sessions": [
                dict({k: v for k, v in s.items() if k != "cmd_ts"}, commands=s["commands"][-5:],
                     **{k: where(s["src_ip"])[k] for k in ("cc", "country", "city")})
                for s in recent
            ],
            "events": new,
            "last_id": next_id - 1,
        })


if __name__ == "__main__":
    for fn in (tail_forever, geo_worker, vt_worker):
        threading.Thread(target=fn, daemon=True).start()
    if not VT_KEY:
        print("VT_API_KEY not set: malware samples will link to VirusTotal but won't be looked up automatically.")
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), threaded=True)
