"""NetFlow Panel server — Python stdlib HTTP, MySQL, AJAX JSON API.
Light: no framework. Serves static/ + /api/* + FlowDS-compatible
/api/v1/interfaces and /api/v1/traffic/batch (API-key auth)."""
import json, os, re, secrets, subprocess, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from .db import DB, hash_password, check_password, sha256, now
from .collector import db_size_report, health, interfaces_env_names

STATIC = os.path.join(os.path.dirname(__file__), "..", "static")
db = None
_NFDUMP_CACHE = {}

def interfaces():
    merged = {}
    manual_rows = {}
    try:
        for r in db.all("SELECT * FROM interfaces_meta ORDER BY ifindex"):
            merged[int(r["ifindex"])] = {"router_name": r["router_name"], "ifindex": int(r["ifindex"]),
                "interface_name": r["interface_name"], "description": r["description"] or "",
                "manual": bool(r.get("manual"))}
            if r.get("manual"):
                manual_rows[int(r["ifindex"])] = dict(merged[int(r["ifindex"])])
    except Exception:
        pass
    try:
        import pymysql
        c = pymysql.connect(host=os.environ.get("META_MYSQL_HOST", os.environ.get("MYSQL_HOST", "127.0.0.1")),
            user=os.environ.get("META_MYSQL_USER", os.environ.get("MYSQL_USER", "netflow_panel")),
            password=os.environ.get("META_MYSQL_PASSWORD", os.environ.get("MYSQL_PASSWORD", "")),
            database="netflow_meta", cursorclass=pymysql.cursors.DictCursor, connect_timeout=5)
        with c.cursor() as cur:
            cur.execute("SELECT router_name,ifindex,ifname,description FROM interfaces ORDER BY ifindex")
            rows = cur.fetchall()
        c.close()
        for r in rows:
            merged[int(r["ifindex"])] = {"router_name": r["router_name"], "ifindex": int(r["ifindex"]),
                "interface_name": r["ifname"], "description": r["description"] or ""}
    except Exception:
        pass
    for idx, d in interfaces_env_names().items():
        if merged.get(idx, {}).get("interface_name", "").startswith("if") or idx not in merged:
            merged[idx] = d
    try:
        st, body = nfsen_api("/api/v1/interfaces")
        for r in (body.get("interfaces") or []) if isinstance(body, dict) else []:
            idx = int(r.get("ifindex") or 0)
            name = r.get("interface_name") or r.get("ifname") or r.get("name") or ""
            if idx and name:
                merged[idx] = {"router_name": r.get("router_name") or "Cisco7606", "ifindex": idx,
                    "interface_name": name, "description": r.get("description") or ""}
    except Exception:
        pass
    for idx, d in manual_rows.items():
        merged[idx] = d
    for r in db.all("SELECT DISTINCT ifindex FROM buckets UNION SELECT DISTINCT ifindex FROM daily"):
        merged.setdefault(int(r["ifindex"]), {"router_name": "Cisco7606", "ifindex": int(r["ifindex"]),
            "interface_name": f"if{r['ifindex']}", "description": ""})
    totals = {int(r["ifindex"]): r for r in db.all(
        "SELECT ifindex,SUM(in_bytes) in_bytes,SUM(out_bytes) out_bytes FROM daily GROUP BY ifindex")}
    latest = {}
    try:
        for r in db.all("""SELECT b.ifindex,b.bucket_ts,b.in_bytes,b.out_bytes FROM buckets b
            JOIN (SELECT ifindex,MAX(bucket_ts) m FROM buckets GROUP BY ifindex) x
            ON x.ifindex=b.ifindex AND x.m=b.bucket_ts"""):
            latest[int(r["ifindex"])] = r
    except Exception:
        pass
    out = []
    for k in sorted(merged):
        d = merged[k]; t = totals.get(k, {}); last = latest.get(k, {})
        d["in_bytes"] = int(t.get("in_bytes") or 0); d["out_bytes"] = int(t.get("out_bytes") or 0)
        # Current speed = exact bytes in the latest 3-minute bucket.
        d["in_bps"] = int(last.get("in_bytes") or 0) * 8 / 180
        d["out_bps"] = int(last.get("out_bytes") or 0) * 8 / 180
        # Customer-view direction, identical to nfsen-traffic-api/FlowDS:
        # upload = flow input interface (customer -> router) = in_bytes
        # download = flow output interface (router -> customer) = out_bytes
        d["upload_bps"] = d["in_bps"]; d["download_bps"] = d["out_bps"]
        d["upload_bytes"] = d["in_bytes"]; d["download_bytes"] = d["out_bytes"]
        d["last_seen"] = int(last["bucket_ts"]) if last.get("bucket_ts") else None
        d["status"] = "up" if d["last_seen"] and now() - d["last_seen"] < 900 else "down"
        out.append(d)
    return out

def device_totals():
    """Device throughput from ONE latest bucket.

    Every flow is counted once on its input interface (in_bytes) and
    once on its output interface (out_bytes), so SUM(in) == SUM(out)
    == total flow bytes -- the same total nfsen-ng shows. Labelling
    those two sums "download"/"upload" was wrong: they are the same
    traffic entering and leaving, hence always equal. Correct totals:
      throughput_bps = one-way device throughput (nfsen-ng total)
      ingress_bps / egress_bps = aggregate in / out over all ports
      combined_bps = ingress+egress (traffic handled by all ports;
                     counts each flow twice, in + out)
    Per-interface download/upload keep customer-view semantics."""
    row = db.one("SELECT MAX(bucket_ts) m FROM buckets")
    ts = row["m"] if row else None
    if not ts:
        return {"bucket_ts": None, "in_bps": 0, "out_bps": 0,
                "upload_bps": 0, "download_bps": 0, "throughput_bps": 0,
                "ingress_bps": 0, "egress_bps": 0, "combined_bps": 0}
    r = db.one("SELECT SUM(in_bytes) i, SUM(out_bytes) o FROM buckets WHERE bucket_ts=?", (ts,)) or {}
    in_bps = int(r.get("i") or 0) * 8 / 180
    out_bps = int(r.get("o") or 0) * 8 / 180
    return {"bucket_ts": int(ts), "in_bps": in_bps, "out_bps": out_bps,
            "upload_bps": in_bps, "download_bps": out_bps,
            "throughput_bps": max(in_bps, out_bps),
            "ingress_bps": in_bps, "egress_bps": out_bps,
            "combined_bps": in_bps + out_bps}

def _env_file(path):
    out={}
    try:
        for line in open(path):
            line=line.strip()
            if line and not line.startswith("#") and "=" in line:
                k,v=line.split("=",1); out[k.strip()]=v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out

def nfsen_api(path):
    """Call the existing nfsen-traffic-api (127.0.0.1:8088) with its token
    from /etc/nfsen-traffic-api.env. Returns (status, dict)."""
    env=_env_file(os.environ.get("NFSEN_API_ENV","/etc/nfsen-traffic-api.env"))
    token=os.environ.get("NFSEN_API_TOKEN") or env.get("API_TOKEN","")
    base=os.environ.get("NFSEN_API_URL","http://127.0.0.1:8088")
    req=urllib.request.Request(base+path,headers={"Authorization":"Bearer "+token})
    try:
        with urllib.request.urlopen(req,timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {"error":"nfsen-traffic-api error"}
    except Exception as e:
        return 0, {"error":f"nfsen-traffic-api unreachable: {e}","connected":False}

def import_previous_key():
    env=_env_file(os.environ.get("NFSEN_API_ENV","/etc/nfsen-traffic-api.env"))
    token=os.environ.get("NFSEN_API_TOKEN") or env.get("API_TOKEN","")
    if not token: return
    if not db.one("SELECT id FROM api_keys WHERE key_hash=?",(sha256(token),)):
        db.q("INSERT INTO api_keys(name,key_hash,prefix,scopes,created_at) VALUES (?,?,?,?,?)",
             ("nfsen-traffic-api (previous)",sha256(token),token[:10],"read",now()))
        if db.sqlite: db.conn.commit()


def parse_flow_csv(text):
    """Parse real nfdump -o csv output. Header uses abbreviated names:
    ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt,in,out,srcas,dstas
    (aggregated output may add fl). Summary lines are skipped."""
    lines=[l for l in text.splitlines() if l.strip()]
    hi=next((i for i,l in enumerate(lines)
             if ("ibyt" in l.lower() or "bytes" in l.lower()) and "," in l), None)
    if hi is None: return []
    hdr=[h.strip().lower() for h in lines[hi].split(",")]
    def col(d,*names):
        for n in names:
            if d.get(n) not in (None,""): return d[n]
        return ""
    rows=[]
    for line in lines[hi+1:]:
        if line.lower().startswith("summary"): continue
        parts=line.split(",")
        if len(parts) < len(hdr): continue
        d=dict(zip(hdr,parts))
        try:
            b=int(float(col(d,"ibyt","bytes","octets") or 0))
            pk=int(float(col(d,"ipkt","packets") or 0))
            fl=int(float(col(d,"fl","flows") or 1))
        except ValueError:
            continue
        rows.append({"key":col(d,"sa","srcip","src"),"src":col(d,"sa","srcip","src"),
            "dst":col(d,"da","dstip","dst"),"srcport":col(d,"sp","srcport"),
            "dstport":col(d,"dp","dstport"),"proto":col(d,"pr","proto"),
            "srcas":col(d,"srcas"),"dstas":col(d,"dstas"),"ts":col(d,"ts"),
            "bytes":b,"packets":pk,"flows":fl})
    return rows

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200, cookie=None):
        body = json.dumps(obj, default=lambda o: int(o) if type(o).__name__=="Decimal" else str(o)).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(body)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try: return json.loads(self.rfile.read(n) or b"{}")
        except Exception: return {}
    def user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if "nf_session" not in c: return None
        s = db.one("SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?",
                   (sha256(c["nf_session"].value), now()))
        return db.one("SELECT id,username,role FROM users WHERE id=? AND active=1",
                      (s["user_id"],)) if s else None
    def api_key_ok(self, scope="read"):
        tok = (self.headers.get("Authorization", "").replace("Bearer ", "")
               or self.headers.get("X-API-Token", ""))
        if not tok: return False
        k = db.one("SELECT * FROM api_keys WHERE key_hash=? AND active=1", (sha256(tok),))
        if not k or scope not in (k["scopes"] or ""): return False
        db.q("UPDATE api_keys SET last_used_at=? WHERE id=?", (now(), k["id"]))
        if db.sqlite: db.conn.commit()
        return True
    def require(self, admin=False):
        u = self.user()
        if not u: self.send_json({"error": "unauthorized"}, 401); return None
        if admin and u["role"] != "admin":
            self.send_json({"error": "admin only"}, 403); return None
        return u

    def _safe(self, method):
        try:
            self.route(method)
        except Exception as e:
            import traceback; traceback.print_exc()
            try: self.send_json({"error": f"{type(e).__name__}: {e}"}, 500)
            except Exception: pass
    def do_GET(self): self._safe("GET")
    def do_POST(self): self._safe("POST")
    def do_PUT(self): self._safe("PUT")
    def do_DELETE(self): self._safe("DELETE")

    def route(self, method):
        p = urlparse(self.path); path, q = p.path, parse_qs(p.query)
        def qv(k, d=""): return q.get(k, [d])[0]
        if path == "/" or path.startswith("/static/"):
            name = "index.html" if path == "/" else path[8:]
            fp = os.path.normpath(os.path.join(STATIC, name))
            if not fp.startswith(os.path.normpath(STATIC)) or not os.path.isfile(fp):
                return self.send_json({"error": "not found"}, 404)
            data = open(fp, "rb").read()
            ct = {"html": "text/html", "css": "text/css", "js": "text/javascript"}.get(
                fp.rsplit(".", 1)[-1], "application/octet-stream")
            self.send_response(200); self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data))); self.end_headers()
            return self.wfile.write(data)
        if path == "/api/health" or path == "/health":
            h=health(db); st,body=nfsen_api("/health")
            h["nfsen_api"]={"connected":st==200,"status":st,**(body if isinstance(body,dict) else {})}
            return self.send_json(h)
        if path == "/api/auth/login" and method == "POST":
            b = self.body()
            u = db.one("SELECT * FROM users WHERE username=? AND active=1", (b.get("username", ""),))
            if not u or not check_password(b.get("password", ""), u["password_hash"]):
                return self.send_json({"error": "invalid credentials"}, 401)
            tok = secrets.token_urlsafe(32)
            db.q("INSERT INTO sessions VALUES (?,?,?)", (sha256(tok), u["id"], now() + 7 * 86400))
            if db.sqlite: db.conn.commit()
            return self.send_json({"username": u["username"], "role": u["role"]},
                cookie=f"nf_session={tok}; HttpOnly; Path=/; SameSite=Lax; Max-Age={7*86400}")
        if path == "/api/auth/logout":
            return self.send_json({"ok": True}, cookie="nf_session=; Path=/; Max-Age=0")
        # FlowDS-compatible API (key auth)
        if path == "/api/v1/interfaces":
            if not (self.api_key_ok() or self.user()):
                return self.send_json({"error": "unauthorized"}, 401)
            return self.send_json({"interfaces": interfaces(), "device": device_totals()})
        if path in ("/api/v1/traffic/batch", "/api/v1/traffic"):
            if not (self.api_key_ok() or self.user()):
                return self.send_json({"error": "unauthorized"}, 401)
            frm, to = qv("from", "1970-01-01"), qv("to", "2999-01-01")
            rows = db.all("""SELECT ifindex,SUM(in_bytes) ub,SUM(out_bytes) db_,SUM(flows) fl
                             FROM daily WHERE day BETWEEN ? AND ? GROUP BY ifindex""", (frm, to))
            names = {i["ifindex"]: i["interface_name"] for i in interfaces()}
            return self.send_json({"results": [
                {"interface": names.get(r["ifindex"], f"if{r['ifindex']}"), "ifindex": r["ifindex"],
                 "upload_bytes": int(r["ub"] or 0), "download_bytes": int(r["db_"] or 0),
                 "total_bytes": int((r["ub"] or 0) + (r["db_"] or 0)), "flows": int(r["fl"] or 0)}
                for r in rows]})
        u = self.require()
        if not u: return
        if path == "/api/me": return self.send_json(u)
        if path == "/api/me/password" and method == "POST":
            b=self.body(); cur=db.one("SELECT password_hash FROM users WHERE id=?",(u["id"],))
            if not check_password(b.get("current_password",""),cur["password_hash"]):
                return self.send_json({"error":"current password is incorrect"},400)
            if len(b.get("new_password",""))<8:
                return self.send_json({"error":"new password must be at least 8 characters"},400)
            db.q("UPDATE users SET password_hash=? WHERE id=?",
                 (hash_password(b["new_password"]),u["id"]))
            if db.sqlite: db.conn.commit()
            return self.send_json({"ok":True})
        if path.startswith("/api/nfsen/"):
            sub=path[len("/api/nfsen"):]
            if sub not in ("/health","/api/v1/interfaces","/api/v1/traffic/batch"):
                sub={"/interfaces":"/api/v1/interfaces","/traffic":"/api/v1/traffic/batch"}.get(sub,sub)
            qs=("?"+p.query) if p.query else ""
            st,body=nfsen_api(sub+qs)
            return self.send_json(body if isinstance(body,dict) else {"data":body},
                                  st if st else 502)
        if path == "/api/live":
            h=health(db); last=db.one("SELECT MAX(bucket_ts) m,COUNT(*) c FROM buckets")
            tot=db.one("SELECT SUM(in_bytes) i,SUM(out_bytes) o FROM daily")
            return self.send_json({"server_time":now(),"health":h,
              "last_bucket_ts":last["m"] if last else None,
              "buckets":last["c"] if last else 0,
              "interfaces":len(interfaces()),
              "total_in_bytes":int((tot or {}).get("i") or 0),
              "total_out_bytes":int((tot or {}).get("o") or 0), "device": device_totals()})
        if path == "/api/interfaces": return self.send_json({"interfaces": interfaces(), "device": device_totals()})
        if path.startswith("/api/interface-meta"):
            return self.crud_interface_meta(method, path, qv, u)
        if path == "/api/alerts":
            return self.send_json({"alerts": db.all(
                "SELECT * FROM alerts ORDER BY started_at DESC LIMIT 50")})
        if path == "/api/series":
            def _ts(v, dflt):
                try: return int(float(v))
                except Exception:
                    try:
                        from datetime import datetime
                        return int(datetime.fromisoformat(str(v).replace("Z","+00:00")).timestamp())
                    except Exception: return dflt
            frm, to = _ts(qv("from"), now() - 86400), _ts(qv("to"), now())
            step = max(180, int(float(qv("step", 180))))
            ifx = qv("interface")
            if ifx and not str(ifx).isdigit():
                m = {i["interface_name"]: i["ifindex"] for i in interfaces()}
                ifx = str(m.get(ifx, ""))
            sql = """SELECT FLOOR(bucket_ts/?)*? ts, SUM(in_bytes) in_bytes, SUM(out_bytes) out_bytes,
                     SUM(in_packets) in_packets, SUM(out_packets) out_packets, SUM(flows) flows
                     FROM buckets WHERE bucket_ts BETWEEN ? AND ?"""
            args = [step, step, frm, to]
            if ifx: sql += " AND ifindex=?"; args.append(int(ifx))
            sql += " GROUP BY ts ORDER BY ts"
            pts=db.all(sql,args)
            for pt in pts:
                pt["bucket_seconds"]=step
                pt["in_bps"]=(int(pt["in_bytes"] or 0)*8)/step
                pt["out_bps"]=(int(pt["out_bytes"] or 0)*8)/step
                pt["upload_bps"]=pt["in_bps"]; pt["download_bps"]=pt["out_bps"]
            last=db.one("SELECT MAX(bucket_ts) m FROM buckets"); return self.send_json({"points":pts,"step":step,"server_time":now(),"last_bucket_ts":last["m"] if last else None})
        if path == "/api/daily":
            rows = db.all("""SELECT day date,ifindex,in_bytes,out_bytes,
                             in_bytes+out_bytes total_bytes,flows FROM daily
                             WHERE day BETWEEN ? AND ? ORDER BY day,ifindex""",
                          (qv("from", "1970-01-01"), qv("to", "2999-01-01")))
            names = {i["ifindex"]: i["interface_name"] for i in interfaces()}
            for r in rows: r["interface"] = names.get(r["ifindex"], f"if{r['ifindex']}")
            return self.send_json({"rows": rows})
        if path == "/api/usage":
            gran = qv("granularity", "day")
            frm, to = qv("from","1970-01-01"), qv("to","2999-01-01")
            if gran == "hour":
                cur_hour = (now() // 3600) * 3600
                if db.sqlite:
                    rows = db.all("""SELECT period,ifindex,SUM(in_bytes) in_bytes,
                        SUM(out_bytes) out_bytes,SUM(total_bytes) total_bytes,SUM(flows) flows FROM (
                        SELECT strftime('%Y-%m-%d %H:00',hour_ts,'unixepoch') period,ifindex,
                        in_bytes,out_bytes,in_bytes+out_bytes total_bytes,flows FROM hourly
                        UNION ALL
                        SELECT strftime('%Y-%m-%d %H:00',bucket_ts,'unixepoch'),ifindex,
                        in_bytes,out_bytes,in_bytes+out_bytes,flows
                        FROM buckets WHERE bucket_ts>=?) GROUP BY period,ifindex
                        ORDER BY period,ifindex""", (cur_hour,))
                else:
                    rows = db.all("""SELECT period,ifindex,SUM(in_bytes) in_bytes,
                        SUM(out_bytes) out_bytes,SUM(total_bytes) total_bytes,SUM(flows) flows FROM (
                        SELECT DATE_FORMAT(FROM_UNIXTIME(hour_ts),'%Y-%m-%d %H:00') period,ifindex,
                        in_bytes,out_bytes,in_bytes+out_bytes total_bytes,flows FROM hourly
                        UNION ALL
                        SELECT DATE_FORMAT(FROM_UNIXTIME(bucket_ts),'%Y-%m-%d %H:00'),ifindex,
                        in_bytes,out_bytes,in_bytes+out_bytes,flows
                        FROM buckets WHERE bucket_ts>=?) u GROUP BY period,ifindex
                        ORDER BY period,ifindex""", (cur_hour,))
                rows=[r for r in rows if frm <= str(r["period"])[:10] <= to]
            else:
                fmt = {"day":"%Y-%m-%d","month":"%Y-%m","year":"%Y"}.get(gran,"%Y-%m-%d")
                rows = db.all(f"""SELECT DATE_FORMAT(day,'{fmt}') period,ifindex,
                    SUM(in_bytes) in_bytes,SUM(out_bytes) out_bytes,
                    SUM(in_bytes+out_bytes) total_bytes,SUM(flows) flows
                    FROM daily WHERE day BETWEEN ? AND ? GROUP BY period,ifindex ORDER BY period,ifindex"""
                    if not db.sqlite else
                    f"""SELECT strftime('{fmt}',day) period,ifindex,
                    SUM(in_bytes) in_bytes,SUM(out_bytes) out_bytes,
                    SUM(in_bytes+out_bytes) total_bytes,SUM(flows) flows
                    FROM daily WHERE day BETWEEN ? AND ? GROUP BY period,ifindex ORDER BY period,ifindex""",
                    (frm, to))
            names = {i["ifindex"]: i["interface_name"] for i in interfaces()}
            for r in rows:
                r["interface"] = names.get(r["ifindex"], f"if{r['ifindex']}")
                r["date"] = r["period"]
            return self.send_json({"granularity": gran, "rows": rows})
        if path in ("/api/top","/api/flows","/api/conversations"):
            return self.nfdump_query(path, qv)
        if path == "/api/sources":
            h = health(db)
            return self.send_json({"sources":[{"name":os.environ.get("ROUTER_NAME","Cisco7606"),
                "files":h["files"],"newest_age_seconds":h["newest_file_age_seconds"],
                "disk_percent":h["disk_percent"],"gap":h["gap"]}]})
        if path == "/api/db-size":
            return self.send_json(db_size_report(db))
        if path == "/api/settings":
            return self.send_json({"collector_interval_seconds":180,"bucket_retention_days":14,
                "daily_retention":"forever","gap_threshold_seconds":600,
                "disk_warning_percent":80,"nflow_dir":os.environ.get("NFLOW_DIR","/data/nfsen-ng/live/Cisco7606")})
        if path.startswith("/api/filters") or path.startswith("/api/alert-rules"):
            return self.crud_simple(method, path, u)
        if path.startswith("/api/dashboards"):
            return self.crud_dashboards(method, path, u)
        if path.startswith("/api/devices"):
            return self.crud_devices(method, path, u)
        if path.startswith("/api/users"):
            if not self.require(admin=True): return
            return self.crud_users(method, path)
        if path.startswith("/api/keys"):
            if not self.require(admin=True): return
            return self.crud_keys(method, path)
        return self.send_json({"error": "not found"}, 404)

    def crud_interface_meta(self, method, path, qv, u):
        """Interface metadata CRUD: ifIndex + name + description.
        Manual rows (manual=1) win over every automatic source and are
        never overwritten by the collector sync."""
        parts = path.split("/")
        if method == "GET":
            rows = interfaces()
            term = (qv("q", "") or "").strip().lower()
            if term:
                rows = [r for r in rows if term in str(r["ifindex"])
                        or term in (r.get("interface_name") or "").lower()
                        or term in (r.get("description") or "").lower()
                        or term in (r.get("router_name") or "").lower()]
            return self.send_json({"interfaces": rows})
        if u["role"] != "admin":
            return self.send_json({"error": "admin only"}, 403)
        if method == "DELETE":
            try: idx = int(parts[3])
            except Exception: return self.send_json({"error": "invalid ifIndex"}, 400)
            db.q("DELETE FROM interfaces_meta WHERE ifindex=?", (idx,))
            if db.sqlite: db.conn.commit()
            return self.send_json({"ok": True})
        b = self.body()
        try:
            idx = int(parts[3]) if method == "PUT" and len(parts) > 3 else int(b.get("ifindex"))
        except Exception:
            return self.send_json({"error": "ifIndex must be a number"}, 400)
        name = str(b.get("interface_name") or b.get("name") or "").strip()
        desc = str(b.get("description") or "").strip()
        router = str(b.get("router_name") or "Cisco7606").strip() or "Cisco7606"
        if idx < 1 or idx > 2147483647:
            return self.send_json({"error": "ifIndex out of range"}, 400)
        if not name:
            return self.send_json({"error": "interface name is required"}, 400)
        if len(name) > 255 or len(desc) > 512 or len(router) > 128:
            return self.send_json({"error": "value too long"}, 400)
        exists = db.one("SELECT ifindex FROM interfaces_meta WHERE ifindex=?", (idx,))
        if method == "POST" and exists and not b.get("overwrite"):
            return self.send_json({"error": f"ifIndex {idx} already exists; edit it instead"}, 409)
        db.q("""INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at,manual)
                VALUES (?,?,?,?,?,1)
                ON DUPLICATE KEY UPDATE router_name=VALUES(router_name),
                interface_name=VALUES(interface_name),description=VALUES(description),
                updated_at=VALUES(updated_at),manual=1""" if not db.sqlite else
             """INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at,manual)
                VALUES (?,?,?,?,?,1)
                ON CONFLICT(ifindex) DO UPDATE SET router_name=excluded.router_name,
                interface_name=excluded.interface_name,description=excluded.description,
                updated_at=excluded.updated_at,manual=1""",
             (idx, router, name, desc, now()))
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok": True, "ifindex": idx}, 201 if method == "POST" else 200)

    def nfdump_query(self, path, qv):
        from .collector import find_files
        files = find_files()[-1:] if path=="/api/flows" else find_files()[-2:]
        if not files:
            return self.send_json({"rows":[], "summary":{"files":0}, "note":"no capture files"})
        limit = min(1000, max(1, int(qv("limit","50") or 50)))
        stat = qv("stat","srcip")
        cache_key = (path, stat, qv("filter",""), limit, files[-1])
        hit = _NFDUMP_CACHE.get(cache_key)
        if hit and time.time() - hit[0] < 180:
            return self.send_json(hit[1])
        agg = {"srcip":"srcip","dstip":"dstip","srcport":"srcport","dstport":"dstport",
               "proto":"proto","srcas":"srcas","dstas":"dstas"}.get(stat,"srcip")
        if path == "/api/conversations": agg = "srcip,dstip"
        filt = qv("filter","")
        if path == "/api/flows" and filt and not re.fullmatch(r"[A-Za-z0-9 ._:/()<>!=+-]+", filt):
            return self.send_json({"error":"invalid filter"},400)
        # NOTE: "-R /full/path/file1:/full/path/file2" is invalid nfdump
        # syntax (range is dir/file1:file2, same dir) and silently
        # returned zero rows; files also span day directories. Scan
        # each file with -r and aggregate here.
        merged = {}
        raw_rows = []
        errors = []
        def _scan(f):
                if path == "/api/flows":
                    cmd = [os.environ.get("NFDUMP_BIN","nfdump"),"-r",f,"-o","csv","-c",str(limit)]
                    if filt: cmd.append(filt)
                else:
                    cmd = [os.environ.get("NFDUMP_BIN","nfdump"),"-r",f,"-A",agg,"-o","csv","-n",str(limit)]
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                except Exception as e:
                    return [],str(e)
                if r.returncode != 0:
                    return [],(r.stderr or "nfdump failed")[:200]
                return parse_flow_csv(r.stdout),None
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=len(files)) as ex:
            for parsed,err in ex.map(_scan, files):
                if err: errors.append(err); continue
                for row in parsed:
                    if path == "/api/flows":
                        raw_rows.append(row); continue
                    if path == "/api/conversations":
                        key = (row["src"], row["dst"])
                    elif agg == "srcip": key = row["src"]
                    elif agg == "dstip": key = row["dst"]
                    elif agg == "srcport": key = row["srcport"]
                    elif agg == "dstport": key = row["dstport"]
                    elif agg == "proto": key = row["proto"]
                    elif agg == "srcas": key = row["srcas"]
                    else: key = row["dstas"]
                    if key in ("", ("","")): continue
                    m = merged.setdefault(key, {"key": key if isinstance(key,str) else key[0],
                        "src": row["src"], "dst": row["dst"], "srcport": row["srcport"],
                        "dstport": row["dstport"], "proto": row["proto"], "ts": row["ts"],
                        "bytes":0, "packets":0, "flows":0})
                    m["bytes"] += row["bytes"]; m["packets"] += row["packets"]
                    m["flows"] += row["flows"]
        rows = raw_rows if path == "/api/flows" else list(merged.values())
        rows.sort(key=lambda x:-x["bytes"])
        rows = rows[:limit]
        payload = {"rows":rows,"summary":{"files":len(files),
            "total_bytes":sum(r["bytes"] for r in rows),
            "total_packets":sum(r["packets"] for r in rows),
            "total_flows":sum(r["flows"] for r in rows)}}
        if errors and not rows:
            payload["note"] = "nfdump error: " + errors[0]
        _NFDUMP_CACHE.clear(); _NFDUMP_CACHE[cache_key] = (time.time(), payload)
        return self.send_json(payload)

    def crud_simple(self, method, path, u):
        table = "saved_filters" if path.startswith("/api/filters") else "alert_rules"
        parts=path.split("/")
        if method=="GET":
            return self.send_json({"rows":db.all(f"SELECT * FROM {table} ORDER BY id")})
        b=self.body()
        if method=="POST":
            if table=="saved_filters":
                cur=db.q("INSERT INTO saved_filters(user_id,name,expression) VALUES (?,?,?)",
                         (u["id"],b.get("name","filter"),b.get("expression","")))
            else:
                cur=db.q("INSERT INTO alert_rules(name,metric,threshold,cooldown_min,active) VALUES (?,?,?,?,?)",
                         (b.get("name","rule"),b.get("metric","bytes"),int(b.get("threshold",0)),
                          int(b.get("cooldown_min",15)),int(b.get("active",1))))
            if db.sqlite: db.conn.commit()
            return self.send_json({"id":cur.lastrowid},201)
        rid=int(parts[3])
        if method=="DELETE": db.q(f"DELETE FROM {table} WHERE id=?",(rid,))
        elif method=="PUT" and table=="saved_filters":
            db.q("UPDATE saved_filters SET name=?,expression=? WHERE id=?",
                 (b.get("name","filter"),b.get("expression",""),rid))
        elif method=="PUT":
            db.q("UPDATE alert_rules SET name=?,metric=?,threshold=?,cooldown_min=?,active=? WHERE id=?",
                 (b.get("name","rule"),b.get("metric","bytes"),int(b.get("threshold",0)),
                  int(b.get("cooldown_min",15)),int(b.get("active",1)),rid))
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok":True})

    def crud_dashboards(self, method, path, u):
        parts = path.split("/")
        if method == "GET":
            rows = db.all("SELECT * FROM dashboards WHERE user_id=? ORDER BY id", (u["id"],))
            for r in rows: r["panels"] = json.loads(r["panels"] or "[]")
            return self.send_json({"dashboards": rows})
        b = self.body()
        if method == "POST":
            cur = db.q("INSERT INTO dashboards(user_id,name,panels,updated_at,device) VALUES (?,?,?,?,?)",
                       (u["id"], b.get("name", "Dashboard"), json.dumps(b.get("panels", [])), now(),
                        str(b.get("device") or "")[:128]))
            if db.sqlite: db.conn.commit()
            return self.send_json({"id": cur.lastrowid}, 201)
        did = int(parts[3])
        if method == "PUT":
            cur = db.one("SELECT device FROM dashboards WHERE id=? AND user_id=?", (did, u["id"])) or {}
            db.q("UPDATE dashboards SET name=?,panels=?,updated_at=?,device=? WHERE id=? AND user_id=?",
                 (b.get("name", "Dashboard"), json.dumps(b.get("panels", [])), now(),
                  str(b["device"])[:128] if b.get("device") is not None else (cur.get("device") or ""),
                  did, u["id"]))
        elif method == "DELETE":
            db.q("DELETE FROM dashboards WHERE id=? AND user_id=?", (did, u["id"]))
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok": True})

    def crud_devices(self, method, path, u):
        """Connected flow-exporter devices, configurable graphically
        after install (no config files). Dashboards reference a device
        by name, so each device can have its own dashboards."""
        parts = path.split("/")
        if method == "GET":
            rows = db.all("SELECT * FROM devices ORDER BY id")
            ifaces = interfaces()
            for r in rows:
                mine = [i for i in ifaces if (i.get("router_name") or "") == r["name"]]
                r["interfaces"] = len(mine)
                r["dashboards"] = (db.one(
                    "SELECT COUNT(*) c FROM dashboards WHERE device=?", (r["name"],)) or {}).get("c", 0)
                r["connected"] = bool(r["active"]) and len(mine) > 0
                r["status"] = "connected" if r["connected"] else ("disabled" if not r["active"] else "configured")
            return self.send_json({"devices": rows})
        if u["role"] != "admin":
            return self.send_json({"error": "admin only"}, 403)
        if method == "DELETE":
            try: did = int(parts[3])
            except Exception: return self.send_json({"error": "invalid device id"}, 400)
            db.q("DELETE FROM devices WHERE id=?", (did,))
            if db.sqlite: db.conn.commit()
            return self.send_json({"ok": True})
        b = self.body()
        name = str(b.get("name") or "").strip()
        ip = str(b.get("ip") or "").strip()
        flow_dir = str(b.get("flow_dir") or "").strip()
        desc = str(b.get("description") or "").strip()
        try: port = int(b.get("udp_port") or 9996)
        except Exception: return self.send_json({"error": "UDP port must be a number"}, 400)
        if not name:
            return self.send_json({"error": "device name is required"}, 400)
        if len(name) > 128 or len(ip) > 64 or len(flow_dir) > 512 or len(desc) > 512:
            return self.send_json({"error": "value too long"}, 400)
        if ip and not re.fullmatch(r"[0-9A-Za-z.:_-]+", ip):
            return self.send_json({"error": "invalid IP / hostname"}, 400)
        if flow_dir and not flow_dir.startswith("/"):
            return self.send_json({"error": "capture directory must be an absolute path"}, 400)
        if port < 1 or port > 65535:
            return self.send_json({"error": "UDP port out of range"}, 400)
        active = int(b.get("active", 1) or 0)
        try:
            if method == "POST":
                cur = db.q("""INSERT INTO devices(name,ip,flow_dir,udp_port,description,active,created_at,updated_at)
                              VALUES (?,?,?,?,?,?,?,?)""",
                           (name, ip, flow_dir, port, desc, active, now(), now()))
                did = cur.lastrowid
            else:
                did = int(parts[3])
                db.q("""UPDATE devices SET name=?,ip=?,flow_dir=?,udp_port=?,description=?,active=?,updated_at=?
                        WHERE id=?""", (name, ip, flow_dir, port, desc, active, now(), did))
        except Exception as e:
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                return self.send_json({"error": f"device '{name}' already exists"}, 409)
            raise
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok": True, "id": did}, 201 if method == "POST" else 200)

    def crud_users(self, method, path):
        parts = path.split("/")
        if method == "GET":
            return self.send_json({"users": db.all(
                "SELECT id,username,role,active,created_at FROM users ORDER BY id")})
        b = self.body()
        if method == "POST":
            cur = db.q("INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)",
                       (b["username"], hash_password(b["password"]), b.get("role", "viewer"), now()))
            if db.sqlite: db.conn.commit()
            return self.send_json({"id": cur.lastrowid}, 201)
        uid = int(parts[3])
        if method == "PUT":
            db.q("UPDATE users SET role=?,active=? WHERE id=?",
                 (b.get("role", "viewer"), int(b.get("active", 1)), uid))
            if b.get("password"):
                db.q("UPDATE users SET password_hash=? WHERE id=?", (hash_password(b["password"]), uid))
        elif method == "DELETE":
            db.q("DELETE FROM users WHERE id=?", (uid,))
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok": True})

    def crud_keys(self, method, path):
        parts = path.split("/")
        if method == "GET":
            import_previous_key()
            rows=db.all("SELECT id,name,prefix,scopes,active,created_at,last_used_at FROM api_keys ORDER BY id")
            for r in rows:
                r["enabled"]=bool(r["active"]); r["role"]="admin" if "admin" in (r["scopes"] or "") else "viewer"
                r["expires_at"]=None
            return self.send_json({"keys": rows})
        b = self.body()
        if method == "POST":
            key = "nf_" + secrets.token_urlsafe(32)
            cur = db.q("""INSERT INTO api_keys(name,key_hash,prefix,scopes,created_at)
                          VALUES (?,?,?,?,?)""",
                       (b.get("name", "key"), sha256(key), key[:10], b.get("scopes") or ("read admin" if b.get("role")=="admin" else "read"), now()))
            if db.sqlite: db.conn.commit()
            return self.send_json({"id": cur.lastrowid, "key": key}, 201)  # shown once
        kid = int(parts[3])
        if method == "PUT":
            db.q("UPDATE api_keys SET name=?,scopes=?,active=? WHERE id=?",
                 (b.get("name", "key"), b.get("scopes") or ("read admin" if b.get("role")=="admin" else "read"),
                  int(b.get("active", b.get("enabled", 1))), kid))
        elif method == "DELETE":
            db.q("DELETE FROM api_keys WHERE id=?", (kid,))
        if db.sqlite: db.conn.commit()
        return self.send_json({"ok": True})

def main():
    global db
    db = DB(); db.init()
    if not db.one("SELECT id FROM users LIMIT 1"):
        pw = os.environ.get("NETFLOW_ADMIN_PASSWORD") or secrets.token_urlsafe(16)
        db.q("INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)",
             (os.environ.get("NETFLOW_ADMIN_USER", "admin"), hash_password(pw), "admin", now()))
        if db.sqlite: db.conn.commit()
        if not os.environ.get("NETFLOW_ADMIN_PASSWORD"):
            open("/etc/netflow-panel-admin.txt", "w").write(f"admin / {pw}\n")
            os.chmod("/etc/netflow-panel-admin.txt", 0o600)
    port = int(os.environ.get("NETFLOW_PORT", "8090"))
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()

if __name__ == "__main__":
    main()
