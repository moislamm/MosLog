#!/usr/bin/env python3
"""MosLog — standalone lightweight rsyslog GUI / SIEM-lite.

Stdlib-only Python app: HTTP UI/API + internal TCP ingest from rsyslog,
SQLite WAL + FTS5 storage. No external service dependencies.
"""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import queue
import re
import secrets
import shlex
import socket
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "1.0.0"
DATA_DIR = os.environ.get("MOSLOG_DATA", "/data")
DB_PATH = os.path.join(DATA_DIR, "moslog.db")
HOST = os.environ.get("MOSLOG_HOST", "0.0.0.0")
PORT = int(os.environ.get("MOSLOG_PORT", "8080"))
INGEST_HOST = os.environ.get("MOSLOG_INGEST_HOST", "0.0.0.0")
INGEST_PORT = int(os.environ.get("MOSLOG_INGEST_PORT", "1601"))

SEVERITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
SEV_BY_NAME = {n: i for i, n in enumerate(SEVERITIES)}
SEV_BY_NAME.update({"emerg": 0, "crit": 2, "err": 3, "warn": 4, "information": 6})
FACILITIES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp",
              "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
              "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"]

DEFAULT_SETTINGS = {
    "retention_days": "30",
    "max_storage_mb": "2048",
    "sender_allowlist": "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128",
    "rate_per_sec_per_sender": "2000",
    "max_message_bytes": "16384",
    "notifications_enabled": "false",
    "ingest_token": "",
}

_db_lock = threading.RLock()
_ingest_queue = queue.Queue(maxsize=200000)
_counters = defaultdict(int)
_counter_lock = threading.Lock()
_rate = defaultdict(deque)
_rate_lock = threading.Lock()
_started = time.time()
_settings_cache = {}
_settings_at = 0.0


def now_ts():
    return time.time()


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    with _db_lock, connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL DEFAULT '',
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer',
          disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          csrf TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY, ts REAL NOT NULL, received_at REAL NOT NULL,
          host TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '',
          facility INTEGER NOT NULL DEFAULT 1, severity INTEGER NOT NULL DEFAULT 6,
          program TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'Servers',
          transport TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '',
          raw TEXT NOT NULL DEFAULT '', fields TEXT NOT NULL DEFAULT '{}');
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_sev_ts ON events(severity, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_cat_ts ON events(category, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_prog_ts ON events(program, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_events_src_ts ON events(source_ip, ts DESC);
        CREATE TABLE IF NOT EXISTS saved_searches(
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, query TEXT NOT NULL DEFAULT '',
          range_minutes INTEGER NOT NULL DEFAULT 60, created_by TEXT NOT NULL DEFAULT '',
          created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS alert_rules(
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
          pattern TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
          max_severity INTEGER NOT NULL DEFAULT 7, threshold INTEGER NOT NULL DEFAULT 10,
          window_minutes INTEGER NOT NULL DEFAULT 5, cooldown_minutes INTEGER NOT NULL DEFAULT 30,
          enabled INTEGER NOT NULL DEFAULT 1, last_fired_at REAL NOT NULL DEFAULT 0,
          created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts(
          id INTEGER PRIMARY KEY, rule_id INTEGER, rule_name TEXT NOT NULL,
          severity TEXT NOT NULL DEFAULT 'warning', title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
          event_count INTEGER NOT NULL DEFAULT 0, first_event_id INTEGER, last_event_id INTEGER,
          status TEXT NOT NULL DEFAULT 'open', created_at REAL NOT NULL, acknowledged_by TEXT NOT NULL DEFAULT '');
        CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY, ts REAL NOT NULL, username TEXT NOT NULL DEFAULT '',
          action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS counters(key TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS seen_sources(
          source TEXT PRIMARY KEY, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
          event_count INTEGER NOT NULL DEFAULT 0);
        """)
        try:
            c.execute("CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5("
                      "message, raw, host, program, category, fields, tokenize='unicode61')")
        except sqlite3.OperationalError:
            pass
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))
        if not get_setting(c, "ingest_token"):
            set_setting(c, "ingest_token", secrets.token_urlsafe(24))
        if c.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0] == 0:
            ts = now_ts()
            rules = [
                ("Repeated SSH failures", "ssh_failures", "failed password", "Auth", 4, 10, 5, 30),
                ("Error burst", "errors", "", "", 3, 50, 5, 30),
                ("Firewall block burst", "firewall_block", "block", "Firewall", 7, 100, 5, 30),
                ("New log source", "new_source", "", "", 7, 1, 1, 0),
            ]
            c.executemany("INSERT INTO alert_rules(name,kind,pattern,category,max_severity,threshold,"
                          "window_minutes,cooldown_minutes,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,1,?)",
                          [r + (ts,) for r in rules])


def get_setting(c, key):
    row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else DEFAULT_SETTINGS.get(key, "")


def set_setting(c, key, value):
    c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, str(value)))


def all_settings(c):
    out = dict(DEFAULT_SETTINGS)
    for r in c.execute("SELECT key,value FROM settings"):
        out[r[0]] = r[1]
    return out


def audit(c, username, action, detail=""):
    c.execute("INSERT INTO audit(ts,username,action,detail) VALUES(?,?,?,?)",
              (now_ts(), username or "", action, str(detail)[:500]))


def bump(key, n=1):
    with _counter_lock:
        _counters[key] += n


def flush_counters(c):
    with _counter_lock:
        items = list(_counters.items())
        _counters.clear()
    for k, v in items:
        c.execute("INSERT INTO counters(key,value) VALUES(?,?) ON CONFLICT(key) "
                  "DO UPDATE SET value=value+excluded.value", (k, v))


def counter_values(c):
    out = {r[0]: r[1] for r in c.execute("SELECT key,value FROM counters")}
    with _counter_lock:
        for k, v in _counters.items():
            out[k] = out.get(k, 0) + v
    return out


# ------------------------------------------------------------------ parsing
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
KV_RE = re.compile(r"(\w[\w.-]*)=(\"[^\"]*\"|'[^']*'|[^\s,;]+)")


def parse_ts(value, fallback=None):
    if value is None or value == "":
        return fallback if fallback is not None else now_ts()
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if value > 10_000_000_000 else float(value)
    s = str(value).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    for fmt in ("%b %d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt).replace(year=datetime.now(timezone.utc).year,
                                                    tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return fallback if fallback is not None else now_ts()


def classify(host, program, message, facility):
    p = (program or "").lower()
    m = (message or "").lower()
    if p in ("sshd", "sudo", "su", "login", "systemd-logind") or "failed password" in m \
            or "authentication failure" in m or facility in (4, 10):
        return "Auth"
    if p in ("filterlog", "pf", "opnsense", "pfsense", "iptables", "nftables", "suricata") \
            or "blocked" in m and ("tcp" in m or "udp" in m or "port" in m):
        return "Firewall"
    if p in ("dhcpd", "dnsmasq", "named", "unbound") or "lease" in m and "dhcp" in (p + m):
        return "Network"
    if "%" in message[:40] and re.search(r"%[A-Z0-9_]+-\d-", message):
        return "Network"
    if p in ("docker", "dockerd", "containerd", "kubelet"):
        return "Servers"
    if any(x in p for x in ("switch", "router", "vlan", "stp", "ospf", "bgp")):
        return "Network"
    return "Servers"


def extract_fields(program, message, base=None):
    fields = dict(base or {})
    for k, v in KV_RE.findall(message or ""):
        fields.setdefault(k.lower(), v.strip("\"'"))
    ips = IP_RE.findall(message or "")
    if ips:
        fields.setdefault("src_ip", ips[0])
        if len(ips) > 1:
            fields.setdefault("dst_ip", ips[1])
    m = re.search(r"[Ff]ailed password for (?:invalid user )?(\S+) from (\S+)", message or "")
    if m:
        fields.update({"user": m.group(1), "src_ip": m.group(2), "auth_result": "failed"})
    m = re.search(r"[Aa]ccepted (?:password|publickey) for (\S+) from (\S+)", message or "")
    if m:
        fields.update({"user": m.group(1), "src_ip": m.group(2), "auth_result": "accepted"})
    m = re.search(r"\b(?:dport|dst_port|destination port)[=:\s]+(\d{1,5})\b", message or "", re.I)
    if m:
        fields.setdefault("dst_port", m.group(1))
    m = re.search(r"\bport (\d{1,5})\b", message or "")
    if m:
        fields.setdefault("port", m.group(1))
    if (program or "").lower() == "filterlog" and "," in message:
        parts = message.split(",")
        fields.setdefault("filterlog_fields", str(len(parts)))
        if len(parts) > 6:
            fields.setdefault("action", parts[6])
    return {str(k)[:64]: str(v)[:512] for k, v in fields.items() if v not in (None, "")}


def parse_syslog_line(raw, source_ip="", transport=""):
    raw = raw.strip("\r\n")
    ev = {"ts": now_ts(), "received_at": now_ts(), "host": "", "source_ip": source_ip,
          "facility": 1, "severity": 6, "program": "", "transport": transport,
          "message": raw, "raw": raw, "fields": {}}
    # JSON payload
    if raw.startswith("{"):
        try:
            return normalise_event(json.loads(raw), source_ip, transport, raw)
        except (ValueError, TypeError):
            pass
    pri = None
    m = re.match(r"^<(\d{1,3})>(.*)$", raw, re.S)
    rest = raw
    if m:
        pri = int(m.group(1))
        ev["facility"], ev["severity"] = pri // 8, pri % 8
        rest = m.group(2)
    # RFC5424: version timestamp host app procid msgid structured-data msg
    m = re.match(r"^1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s?(.*)$", rest, re.S)
    if m:
        ev["ts"] = parse_ts(m.group(1), ev["received_at"])
        ev["host"] = "" if m.group(2) == "-" else m.group(2)
        ev["program"] = "" if m.group(3) == "-" else m.group(3)
        if m.group(4) != "-":
            ev["fields"]["procid"] = m.group(4)
        if m.group(5) != "-":
            ev["fields"]["msgid"] = m.group(5)
        if m.group(6) != "-":
            ev["fields"]["structured_data"] = m.group(6)
        ev["message"] = m.group(7)
    else:
        # RFC3164: Mmm dd hh:mm:ss host program[pid]: message
        m = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
                     r"([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$", rest, re.S)
        if m:
            ev["ts"] = parse_ts(re.sub(r"\s+", " ", m.group(1)), ev["received_at"])
            ev["host"], ev["program"], ev["message"] = m.group(2), m.group(3), m.group(5)
            if m.group(4):
                ev["fields"]["procid"] = m.group(4)
        else:
            m = re.match(r"^(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$", rest, re.S)
            if m and pri is not None:
                ev["host"], ev["program"], ev["message"] = m.group(1), m.group(2), m.group(4)
    # Cisco-style %FAC-SEV-MNEM:
    m = re.search(r"%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+)", ev["program"] + " " + ev["message"])
    if m:
        ev["fields"].update({"mnemonic": m.group(3), "cisco_facility": m.group(1)})
        if pri is None:
            ev["severity"] = int(m.group(2))
    ev["fields"] = extract_fields(ev["program"], ev["message"], ev["fields"])
    ev["category"] = classify(ev["host"], ev["program"], ev["message"], ev["facility"])
    return ev


def normalise_event(data, source_ip="", transport="", raw=None):
    if not isinstance(data, dict):
        data = {"message": str(data)}
    received = now_ts()
    message = str(data.get("message", data.get("msg", data.get("short_message", ""))) or "")
    host = str(data.get("host", data.get("hostname", data.get("_host", ""))) or "")
    program = str(data.get("program", data.get("app", data.get("app_name", data.get("_program", "")))) or "")
    program = re.sub(r"(\[\d+\])?:?$", "", program.strip())
    sev = data.get("severity", data.get("level", 6))
    if isinstance(sev, str):
        sev = SEV_BY_NAME.get(sev.lower(), 6)
    try:
        sev = max(0, min(7, int(sev)))
    except (TypeError, ValueError):
        sev = 6
    fac = data.get("facility", 1)
    if isinstance(fac, str):
        fac = FACILITIES.index(fac.lower()) if fac.lower() in FACILITIES else 1
    fields = {}
    if isinstance(data.get("fields"), dict):
        fields.update(data["fields"])
    for k, v in data.items():
        if k.startswith("_") and k not in ("_host", "_program"):
            fields[k[1:]] = v
    for k in ("src_ip", "dst_ip", "user", "action", "dst_port", "port", "procid", "msgid"):
        if data.get(k) not in (None, ""):
            fields[k] = data[k]
    ev = {
        "ts": parse_ts(data.get("ts", data.get("timestamp", data.get("time"))), received),
        "received_at": received,
        "host": host,
        "source_ip": str(data.get("source_ip", data.get("fromhost_ip", source_ip)) or source_ip),
        "facility": int(fac) if str(fac).isdigit() else 1,
        "severity": sev,
        "program": program,
        "transport": str(data.get("transport", data.get("input", transport)) or transport),
        "message": message,
        "raw": raw if raw is not None else str(data.get("raw", message)),
        "fields": extract_fields(program, message, fields),
    }
    ev["category"] = str(data.get("category", data.get("stream", "")) or
                         classify(host, program, message, ev["facility"]))
    return ev


# ------------------------------------------------------------------ ingest
def cached_settings():
    global _settings_cache, _settings_at
    if time.time() - _settings_at > 5:
        with _db_lock, connect() as c:
            _settings_cache = all_settings(c)
        _settings_at = time.time()
    return _settings_cache


def ip_allowed(allow, ip):
    allow = (allow or "").strip()
    if not allow:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for part in allow.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if addr in ipaddress.ip_network(part, strict=False):
                return True
        except ValueError:
            if part == ip:
                return True
    return False


def sender_allowed(c, ip):
    return ip_allowed(get_setting(c, "sender_allowlist"), ip)


def rate_ok(c, ip, limit=None):
    try:
        if limit is None:
            limit = int(get_setting(c, "rate_per_sec_per_sender") or 0)
    except ValueError:
        limit = 0
    if limit <= 0:
        return True
    t = now_ts()
    with _rate_lock:
        dq = _rate[ip]
        while dq and dq[0] < t - 1:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(t)
        return True


def enqueue_event(ev):
    try:
        _ingest_queue.put_nowait(ev)
        return True
    except queue.Full:
        bump("dropped_queue_full")
        return False


def accept_payload(payload, source_ip, transport):
    """Validate + parse one rsyslog/JSON/syslog payload. Returns True if queued."""
    cfg = cached_settings()
    max_bytes = int(cfg.get("max_message_bytes") or 16384)
    if len(payload.encode("utf-8", "replace")) > max_bytes:
        bump("dropped_oversize")
        return False
    if source_ip and not ip_allowed(cfg.get("sender_allowlist", ""), source_ip):
        bump("dropped_allowlist")
        return False
    if source_ip and not rate_ok(None, source_ip, int(cfg.get("rate_per_sec_per_sender") or 0)):
        bump("dropped_rate_limit")
        return False
    try:
        data = json.loads(payload)
        if isinstance(data, dict) and ("message" in data or "msg" in data or "host" in data):
            ev = normalise_event(data, source_ip, transport, payload)
        else:
            ev = parse_syslog_line(payload, source_ip, transport)
    except (ValueError, TypeError):
        ev = parse_syslog_line(payload, source_ip, transport)
    # rsyslog template supplies the real sender; trust it over the docker peer.
    if ev.get("source_ip") and not ip_allowed(cfg.get("sender_allowlist", ""), ev["source_ip"]):
        bump("dropped_allowlist")
        return False
    bump("received_" + (transport or "unknown").replace("-", "_"))
    return enqueue_event(ev)


def store_events(c, events):
    ids = []
    new_sources = []
    source_agg = {}
    for ev in events:
        cur = c.execute(
            "INSERT INTO events(ts,received_at,host,source_ip,facility,severity,program,category,"
            "transport,message,raw,fields) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev["ts"], ev["received_at"], ev["host"], ev["source_ip"], ev["facility"],
             ev["severity"], ev["program"], ev["category"], ev["transport"],
             ev["message"], ev["raw"], json.dumps(ev["fields"])))
        eid = cur.lastrowid
        ids.append(eid)
        try:
            c.execute("INSERT INTO events_fts(rowid,message,raw,host,program,category,fields) "
                      "VALUES(?,?,?,?,?,?,?)",
                      (eid, ev["message"], ev["raw"], ev["host"], ev["program"],
                       ev["category"], json.dumps(ev["fields"])))
        except sqlite3.OperationalError:
            pass
        source = ev["host"] or ev["source_ip"]
        if source:
            agg = source_agg.setdefault(source, [eid, ev["received_at"], 0])
            agg[2] += 1
    for source, (first_eid, received, count) in source_agg.items():
        row = c.execute("SELECT source FROM seen_sources WHERE source=?", (source,)).fetchone()
        if row is None:
            new_sources.append((source, first_eid))
            c.execute("INSERT INTO seen_sources(source,first_seen,last_seen,event_count) VALUES(?,?,?,?)",
                      (source, received, received, count))
        else:
            c.execute("UPDATE seen_sources SET last_seen=?,event_count=event_count+? WHERE source=?",
                      (received, count, source))
    bump("stored", len(events))
    return ids, new_sources


def evaluate_alerts(c, new_sources):
    t = now_ts()
    for rule in c.execute("SELECT * FROM alert_rules WHERE enabled=1").fetchall():
        if rule["kind"] == "new_source":
            for source, eid in new_sources:
                c.execute("INSERT INTO alerts(rule_id,rule_name,severity,title,detail,event_count,"
                          "first_event_id,last_event_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                          (rule["id"], rule["name"], "notice", f"New log source: {source}",
                           "First event received from this source.", 1, eid, eid, t))
            continue
        if t - rule["last_fired_at"] < rule["cooldown_minutes"] * 60:
            continue
        since = t - rule["window_minutes"] * 60
        sql = "SELECT COUNT(*), MIN(id), MAX(id) FROM events WHERE ts>=? AND severity<=?"
        args = [since, rule["max_severity"]]
        if rule["category"]:
            sql += " AND category=?"
            args.append(rule["category"])
        if rule["pattern"]:
            sql += " AND message LIKE ?"
            args.append("%" + rule["pattern"] + "%")
        count, first_id, last_id = c.execute(sql, args).fetchone()
        if count >= rule["threshold"]:
            sev = "critical" if rule["max_severity"] <= 3 else "warning"
            c.execute("INSERT INTO alerts(rule_id,rule_name,severity,title,detail,event_count,"
                      "first_event_id,last_event_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                      (rule["id"], rule["name"], sev,
                       f"{rule['name']}: {count} events in {rule['window_minutes']} min",
                       f"Threshold {rule['threshold']} reached.", count, first_id, last_id, t))
            c.execute("UPDATE alert_rules SET last_fired_at=? WHERE id=?", (t, rule["id"]))


def writer_thread():
    while True:
        try:
            first = _ingest_queue.get(timeout=1)
        except queue.Empty:
            continue
        batch = [first]
        deadline = time.time() + 0.25
        while len(batch) < 500 and time.time() < deadline:
            try:
                batch.append(_ingest_queue.get(timeout=max(0.01, deadline - time.time())))
            except queue.Empty:
                break
        try:
            with _db_lock, connect() as c:
                _ids, new_sources = store_events(c, batch)
                evaluate_alerts(c, new_sources)
                flush_counters(c)
        except Exception:
            bump("store_errors", len(batch))


def ingest_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((INGEST_HOST, INGEST_PORT))
    srv.listen(128)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=_ingest_conn, args=(conn, addr[0]), daemon=True).start()


def _ingest_conn(conn, peer_ip):
    buf = b""
    with conn:
        while True:
            try:
                chunk = conn.recv(65536)
            except OSError:
                return
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.strip():
                    accept_payload(line.decode("utf-8", "replace"), peer_ip, "rsyslog-tcp")
            if len(buf) > 262144:
                bump("dropped_oversize")
                buf = b""


def run_retention(c):
    cfg = all_settings(c)
    days = max(1, int(cfg.get("retention_days") or 30))
    cutoff = now_ts() - days * 86400
    ids = [r[0] for r in c.execute("SELECT id FROM events WHERE ts<? LIMIT 200000", (cutoff,))]
    _delete_events(c, ids)
    max_mb = max(64, int(cfg.get("max_storage_mb") or 2048))
    deleted = len(ids)
    while db_size_mb() > max_mb:
        ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY ts ASC LIMIT 5000")]
        if not ids:
            break
        _delete_events(c, ids)
        deleted += len(ids)
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return deleted


def _delete_events(c, ids):
    if not ids:
        return
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        marks = ",".join("?" * len(part))
        try:
            c.execute(f"DELETE FROM events_fts WHERE rowid IN ({marks})", part)
        except sqlite3.OperationalError:
            pass
        c.execute(f"DELETE FROM events WHERE id IN ({marks})", part)


def db_size_mb():
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += os.path.getsize(DB_PATH + suffix)
        except OSError:
            pass
    return total / (1024 * 1024)


def retention_thread():
    while True:
        time.sleep(3600)
        try:
            with _db_lock, connect() as c:
                run_retention(c)
        except Exception:
            pass


# ------------------------------------------------------------------ query
def parse_query(q):
    """Return (where_sql, args, fts_terms). Supports field:value, severity:<=3, free text."""
    where, args, terms = [], [], []
    try:
        tokens = shlex.split(q or "")
    except ValueError:
        tokens = (q or "").split()
    field_map = {"host": "host", "source": "host", "program": "program", "app": "program",
                 "stream": "category", "category": "category", "transport": "transport",
                 "source_ip": "source_ip", "facility": "facility"}
    for tok in tokens:
        m = re.match(r"^([a-z_]+):(<=|>=|<|>|=)?(.+)$", tok, re.I)
        if not m:
            terms.append(tok)
            continue
        field, op, value = m.group(1).lower(), m.group(2) or "=", m.group(3)
        if field in ("severity", "level"):
            num = SEV_BY_NAME.get(value.lower())
            if num is None:
                try:
                    num = int(value)
                except ValueError:
                    terms.append(tok)
                    continue
            where.append(f"events.severity {op} ?")
            args.append(num)
        elif field in field_map:
            col = field_map[field]
            if col == "facility" and not value.isdigit():
                value = str(FACILITIES.index(value.lower())) if value.lower() in FACILITIES else value
            if op == "=":
                where.append(f"events.{col} LIKE ?")
                args.append(value if "%" in value else f"%{value}%")
            else:
                where.append(f"events.{col} {op} ?")
                args.append(value)
        elif field in ("ip", "src_ip", "dst_ip", "user", "action", "port", "dst_port"):
            where.append("events.fields LIKE ?")
            args.append(f'%"{field}": "%{value}%"%')
        else:
            terms.append(tok)
    return where, args, terms


def search_events(c, q="", minutes=60, category="", max_severity=None, limit=100, offset=0,
                  ts_from=None, ts_to=None):
    where, args, terms = parse_query(q)
    if ts_from is not None:
        where.append("events.ts>=?")
        args.append(ts_from)
    elif minutes:
        where.append("events.ts>=?")
        args.append(now_ts() - minutes * 60)
    if ts_to is not None:
        where.append("events.ts<=?")
        args.append(ts_to)
    if category and category != "All":
        if category == "Errors":
            where.append("events.severity<=3")
        else:
            where.append("events.category=?")
            args.append(category)
    if max_severity is not None:
        where.append("events.severity<=?")
        args.append(max_severity)
    join = ""
    if terms:
        fts_q = " AND ".join('"' + t.replace('"', '""') + '"' for t in terms)
        try:
            c.execute("SELECT rowid FROM events_fts WHERE events_fts MATCH ? LIMIT 1", (fts_q,))
            join = " JOIN events_fts ON events_fts.rowid=events.id"
            where.append("events_fts MATCH ?")
            args.append(fts_q)
        except sqlite3.OperationalError:
            for t in terms:
                where.append("(events.message LIKE ? OR events.raw LIKE ? OR events.host LIKE ? OR events.program LIKE ?)")
                args.extend([f"%{t}%"] * 4)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = c.execute(f"SELECT COUNT(*) FROM events{join}{clause}", args).fetchone()[0]
    rows = c.execute(
        f"SELECT events.* FROM events{join}{clause} ORDER BY events.ts DESC, events.id DESC LIMIT ? OFFSET ?",
        args + [max(1, min(200, limit)), max(0, offset)]).fetchall()
    return total, [event_dict(r) for r in rows]


def event_dict(r):
    d = dict(r)
    try:
        d["fields"] = json.loads(d.get("fields") or "{}")
    except ValueError:
        d["fields"] = {}
    d["severity_name"] = SEVERITIES[d["severity"]] if 0 <= d["severity"] < 8 else str(d["severity"])
    d["facility_name"] = FACILITIES[d["facility"]] if 0 <= d["facility"] < len(FACILITIES) else str(d["facility"])
    d["time"] = iso(d["ts"])
    return d


# ------------------------------------------------------------------ auth
def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240000)
    return f"pbkdf2${salt.hex()}${dk.hex()}"


def check_password(password, stored):
    try:
        _algo, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 240000)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


# ------------------------------------------------------------------ HTTP
AUTH_CSS = """
/* MosSuite design tokens — shared with MosNIC (frontend/src/index.css). */
:root{--mosnic-bg:#0f172a;--mosnic-surface:#1e293b;--mosnic-surface-muted:#16233a;
--mosnic-text:#f1f5f9;--mosnic-muted:#94a3b8;--mosnic-border:#334155;--mosnic-accent:#0d9488}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:var(--mosnic-bg);color:var(--mosnic-text)}
.auth-wrap{min-height:100dvh;display:grid;place-items:center;padding:20px}
.auth{width:min(420px,100%);background:var(--mosnic-surface);border:1px solid var(--mosnic-border);
border-radius:18px;padding:30px;box-shadow:0 18px 50px rgba(0,0,0,.4)}
.avatar{width:84px;height:84px;border-radius:9999px;object-fit:cover;display:block;margin:0 auto 14px;
box-shadow:0 0 0 2px var(--mosnic-border)}
h1{text-align:center;margin:0;font-size:30px}.tagline{text-align:center;color:var(--mosnic-muted);margin:6px 0 18px}
label{display:block;font-size:13px;color:var(--mosnic-muted);margin:14px 0 5px}
input{width:100%;border:1px solid var(--mosnic-border);background:var(--mosnic-surface-muted);
color:var(--mosnic-text);border-radius:10px;padding:12px}
.btn{width:100%;border:0;background:var(--mosnic-accent);color:#fff;border-radius:11px;
padding:13px;font-weight:800;cursor:pointer;margin-top:18px}
.err{background:rgba(239,68,68,.15);color:#fca5a5;border-radius:10px;padding:10px;font-size:13px}
.muted{color:var(--mosnic-muted);font-size:13px;text-align:center;line-height:1.5}
"""


def auth_page(title, body):
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{title} · MosLog</title><link rel=icon href=/icon.png>"
            f"<style>{AUTH_CSS}</style></head><body>{body}</body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "MosLog/" + VERSION

    def log_message(self, fmt, *args):
        pass

    # -- helpers
    def send_bytes(self, code, data, ctype="application/json", headers=None):
        if isinstance(data, str):
            data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, obj, headers=None):
        self.send_bytes(code, json.dumps(obj), "application/json", headers)

    def redirect(self, path, headers=None):
        h = {"Location": path}
        h.update(headers or {})
        self.send_bytes(302, b"", "text/plain", h)

    def body_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8", "replace") or "{}")
        except ValueError:
            return {}

    def body_form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def current_user(self, c):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get("moslog_session")
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        row = c.execute("SELECT u.*, s.csrf FROM sessions s JOIN users u ON u.id=s.user_id "
                        "WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0",
                        (token_hash, now_ts())).fetchone()
        return dict(row) if row else None

    def require_user(self, c, admin=False):
        user = self.current_user(c)
        if not user:
            self.send_json(401, {"error": "Sign in required"})
            return None
        if self.command in ("POST", "PUT", "DELETE"):
            if not hmac.compare_digest(self.headers.get("X-CSRF", ""), user["csrf"]):
                self.send_json(403, {"error": "CSRF check failed"})
                return None
        if admin and user["role"] != "admin":
            self.send_json(403, {"error": "Admin role required"})
            return None
        return user

    def start_session(self, c, user_id):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        c.execute("INSERT INTO sessions(token_hash,user_id,csrf,created_at,expires_at) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf,
                   now_ts(), now_ts() + 7 * 86400))
        return {"Set-Cookie": f"moslog_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"}

    # -- routing
    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        parsed = urlparse(self.path)
        path, params = parsed.path, {k: v[0] for k, v in parse_qs(parsed.query).items()}
        try:
            with _db_lock, connect() as c:
                self.dispatch(c, path, params)
        except BrokenPipeError:
            pass
        except Exception as exc:  # keep the API honest, never stack-trace to clients
            try:
                self.send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            except Exception:
                pass

    def dispatch(self, c, path, params):
        if path == "/healthz":
            total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            return self.send_json(200, {"status": "ok", "version": VERSION, "events": total,
                                        "queued": _ingest_queue.qsize(),
                                        "uptime_s": int(now_ts() - _started)})
        if path == "/icon.png":
            icon = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.png")
            with open(icon, "rb") as fh:
                return self.send_bytes(200, fh.read(), "image/png",
                                       {"Cache-Control": "public, max-age=86400"})
        user_count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if path == "/setup":
            if user_count:
                return self.redirect("/login")
            if self.command == "GET":
                err = params.get("err", "")
                body = f"""<div class=auth-wrap><div class=auth>
                <img class=avatar src=/icon.png alt=Mo><h1>MosLog</h1>
                <p class=tagline>Mo's Log Centre</p>
                <p class=muted>Create the first administrator account. Logs stay on this server.</p>
                {'<p class=err>'+err+'</p>' if err else ''}
                <form method=post action=/setup>
                <label>Username</label><input name=username required autocomplete=username autofocus>
                <label>Display name</label><input name=display_name autocomplete=name>
                <label>Password (at least 10 characters)</label>
                <input name=password type=password required minlength=10 autocomplete=new-password>
                <label>Confirm password</label>
                <input name=password2 type=password required minlength=10 autocomplete=new-password>
                <button class=btn type=submit>Create admin account</button></form></div></div>"""
                return self.send_bytes(200, auth_page("Set up", body), "text/html; charset=utf-8")
            form = self.body_form()
            if len(form.get("password", "")) < 10 or form.get("password") != form.get("password2"):
                return self.redirect("/setup?err=Passwords+must+match+and+be+at+least+10+characters")
            cur = c.execute("INSERT INTO users(username,display_name,password_hash,role,created_at) "
                            "VALUES(?,?,?,'admin',?)",
                            (form["username"].strip(), form.get("display_name", ""),
                             hash_password(form["password"]), now_ts()))
            audit(c, form["username"], "setup_admin_created")
            return self.redirect("/", self.start_session(c, cur.lastrowid))
        if path == "/login":
            if not user_count:
                return self.redirect("/setup")
            if self.command == "GET":
                err = params.get("err", "")
                body = f"""<div class=auth-wrap><div class=auth>
                <img class=avatar src=/icon.png alt=Mo><h1>MosLog</h1>
                <p class=tagline>Mo's Log Centre</p>
                {'<p class=err>'+err+'</p>' if err else ''}
                <form method=post action=/login>
                <label>Username</label><input name=username required autocomplete=username autofocus>
                <label>Password</label>
                <input name=password type=password required autocomplete=current-password>
                <button class=btn type=submit>Sign in</button></form></div></div>"""
                return self.send_bytes(200, auth_page("Sign in", body), "text/html; charset=utf-8")
            form = self.body_form()
            row = c.execute("SELECT * FROM users WHERE username=? AND disabled=0",
                            (form.get("username", "").strip(),)).fetchone()
            if not row or not check_password(form.get("password", ""), row["password_hash"]):
                audit(c, form.get("username", ""), "login_failed")
                return self.redirect("/login?err=Invalid+username+or+password")
            audit(c, row["username"], "login")
            return self.redirect("/", self.start_session(c, row["id"]))
        if path == "/api/ingest" and self.command == "POST":
            return self.api_ingest(c)
        if path == "/" or path == "/index.html":
            if not user_count:
                return self.redirect("/setup")
            if not self.current_user(c):
                return self.redirect("/login")
            index = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
            with open(index, "rb") as fh:
                return self.send_bytes(200, fh.read(), "text/html; charset=utf-8",
                                       {"Cache-Control": "no-store"})
        if path.startswith("/api/"):
            return self.api(c, path, params)
        return self.send_json(404, {"error": "Not found"})

    def api_ingest(self, c):
        token = self.headers.get("X-Ingest-Token", "")
        user = self.current_user(c)
        if not user and not hmac.compare_digest(token, get_setting(c, "ingest_token")):
            return self.send_json(401, {"error": "Ingest token or sign-in required"})
        data = self.body_json()
        items = data if isinstance(data, list) else [data]
        accepted = 0
        for item in items[:1000]:
            payload = item if isinstance(item, str) else json.dumps(item)
            if accept_payload(payload, self.client_address[0], "http-json"):
                accepted += 1
        return self.send_json(202, {"accepted": accepted, "submitted": len(items)})

    def api(self, c, path, params):
        if path == "/api/logout" and self.command == "POST":
            user = self.require_user(c)
            if not user:
                return
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            if jar.get("moslog_session"):
                c.execute("DELETE FROM sessions WHERE token_hash=?",
                          (hashlib.sha256(jar["moslog_session"].value.encode()).hexdigest(),))
            return self.send_json(200, {"ok": True},
                                  {"Set-Cookie": "moslog_session=; Path=/; HttpOnly; Max-Age=0"})
        user = self.require_user(c)
        if not user:
            return
        if path == "/api/me":
            return self.send_json(200, {"username": user["username"], "role": user["role"],
                                        "csrf": user["csrf"], "version": VERSION})
        if path == "/api/stats":
            return self.send_json(200, self.stats(c))
        if path == "/api/events":
            total, events = search_events(
                c, q=params.get("q", ""), minutes=int(params.get("minutes", 60)),
                category=params.get("category", "All"),
                limit=int(params.get("limit", 50)), offset=int(params.get("offset", 0)))
            return self.send_json(200, {"total": total, "events": events})
        m = re.match(r"^/api/events/(\d+)$", path)
        if m:
            row = c.execute("SELECT * FROM events WHERE id=?", (int(m.group(1)),)).fetchone()
            if not row:
                return self.send_json(404, {"error": "Event not found"})
            return self.send_json(200, event_dict(row))
        if path == "/api/streams":
            since = now_ts() - 3600
            rows = c.execute("SELECT category, COUNT(*) n, SUM(severity<=3) errors, "
                             "COUNT(DISTINCT host) sources FROM events WHERE ts>=? "
                             "GROUP BY category ORDER BY n DESC", (since,)).fetchall()
            return self.send_json(200, {"streams": [
                {"category": r[0], "count": r[1], "per_min": round(r[1] / 60, 1),
                 "errors": r[2] or 0, "sources": r[3]} for r in rows]})
        if path == "/api/dashboard":
            since = now_ts() - int(params.get("minutes", 1440)) * 60
            def top(sql):
                return [dict(r) for r in c.execute(sql, (since,)).fetchall()]
            severities = top("SELECT severity, COUNT(*) count FROM events WHERE ts>=? "
                             "GROUP BY severity ORDER BY severity")
            for s in severities:
                s["severity_name"] = SEVERITIES[s["severity"]]
            return self.send_json(200, {
                "top_sources": top("SELECT host, COUNT(*) count FROM events WHERE ts>=? "
                                   "GROUP BY host ORDER BY count DESC LIMIT 10"),
                "top_programs": top("SELECT program, COUNT(*) count FROM events WHERE ts>=? "
                                    "GROUP BY program ORDER BY count DESC LIMIT 10"),
                "severities": severities,
                "streams": top("SELECT category, COUNT(*) count FROM events WHERE ts>=? "
                               "GROUP BY category ORDER BY count DESC")})
        if path == "/api/alerts":
            alerts = [dict(r) for r in c.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC LIMIT 100")]
            rules = [dict(r) for r in c.execute("SELECT * FROM alert_rules ORDER BY id")]
            return self.send_json(200, {"alerts": alerts, "rules": rules})
        m = re.match(r"^/api/alerts/(\d+)/ack$", path)
        if m and self.command == "POST":
            c.execute("UPDATE alerts SET status='acknowledged', acknowledged_by=? WHERE id=?",
                      (user["username"], int(m.group(1))))
            audit(c, user["username"], "alert_acknowledged", m.group(1))
            return self.send_json(200, {"ok": True})
        if path == "/api/rules" and self.command == "POST":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            d = self.body_json()
            cur = c.execute("INSERT INTO alert_rules(name,kind,pattern,category,max_severity,threshold,"
                            "window_minutes,cooldown_minutes,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,1,?)",
                            (str(d.get("name", "Rule"))[:120], str(d.get("kind", "custom")),
                             str(d.get("pattern", ""))[:200], str(d.get("category", "")),
                             int(d.get("max_severity", 7)), max(1, int(d.get("threshold", 10))),
                             max(1, int(d.get("window_minutes", 5))),
                             int(d.get("cooldown_minutes", 30)), now_ts()))
            audit(c, user["username"], "alert_rule_created", d.get("name", ""))
            return self.send_json(201, {"id": cur.lastrowid})
        m = re.match(r"^/api/rules/(\d+)$", path)
        if m and self.command == "PUT":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            d = self.body_json()
            c.execute("UPDATE alert_rules SET enabled=? WHERE id=?",
                      (1 if d.get("enabled") else 0, int(m.group(1))))
            audit(c, user["username"], "alert_rule_toggled", m.group(1))
            return self.send_json(200, {"ok": True})
        if path == "/api/saved":
            if self.command == "POST":
                d = self.body_json()
                cur = c.execute("INSERT INTO saved_searches(name,query,range_minutes,created_by,created_at) "
                                "VALUES(?,?,?,?,?)",
                                (str(d.get("name", "Search"))[:120], str(d.get("query", ""))[:500],
                                 int(d.get("range_minutes", 60)), user["username"], now_ts()))
                return self.send_json(201, {"id": cur.lastrowid})
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM saved_searches ORDER BY created_at DESC LIMIT 50")]
            return self.send_json(200, {"searches": rows})
        if path == "/api/inputs":
            counters = counter_values(c)
            dropped = sum(v for k, v in counters.items() if k.startswith("dropped"))
            cfg = all_settings(c)
            return self.send_json(200, {
                "inputs": [
                    {"name": "UDP syslog", "endpoint": "5514/udp", "status": "listening",
                     "received": counters.get("received_imudp", 0)},
                    {"name": "TCP syslog", "endpoint": "5514/tcp", "status": "listening",
                     "received": counters.get("received_imtcp", 0)},
                    {"name": "TLS syslog", "endpoint": "not configured", "status": "disabled",
                     "received": 0},
                    {"name": "HTTP JSON ingest", "endpoint": "POST /api/ingest", "status": "listening",
                     "received": counters.get("received_http_json", 0)},
                ],
                "allowlist": cfg["sender_allowlist"], "rate": cfg["rate_per_sec_per_sender"],
                "max_bytes": cfg["max_message_bytes"], "dropped": dropped,
                "ingest_token": cfg["ingest_token"] if user["role"] == "admin" else ""})
        if path == "/api/inputs/rotate-token" and self.command == "POST":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            set_setting(c, "ingest_token", secrets.token_urlsafe(24))
            audit(c, user["username"], "ingest_token_rotated")
            return self.send_json(200, {"ok": True})
        if path == "/api/parsers":
            return self.send_json(200, {"parsers": [
                {"name": "RFC5424 syslog", "extracts": "timestamp, host, program, procid, msgid, structured data", "stream": "auto"},
                {"name": "RFC3164 syslog", "extracts": "timestamp, host, program, pid", "stream": "auto"},
                {"name": "JSON / GELF-style", "extracts": "host, program, severity, custom fields", "stream": "auto"},
                {"name": "SSH / auth", "extracts": "user, source IP, auth result", "stream": "Auth"},
                {"name": "Firewall / filterlog", "extracts": "action, source/destination IP and port", "stream": "Firewall"},
                {"name": "DHCP", "extracts": "host, lease, VLAN where present", "stream": "Network"},
                {"name": "Docker", "extracts": "container, restart/health events", "stream": "Servers"},
                {"name": "Switch / Cisco-style", "extracts": "facility, severity, mnemonic, VLAN/port", "stream": "Network"},
                {"name": "key=value", "extracts": "all key=value pairs into parsed fields", "stream": "auto"},
            ]})
        if path == "/api/settings":
            if self.command == "PUT":
                if user["role"] != "admin":
                    return self.send_json(403, {"error": "Admin role required"})
                d = self.body_json()
                allowed = set(DEFAULT_SETTINGS) - {"ingest_token"}
                for k, v in d.items():
                    if k in allowed:
                        set_setting(c, k, v)
                audit(c, user["username"], "settings_updated", ",".join(sorted(d.keys())))
                globals()["_settings_at"] = 0.0
                return self.send_json(200, {"ok": True})
            cfg = all_settings(c)
            if user["role"] != "admin":
                cfg.pop("ingest_token", None)
            return self.send_json(200, {"settings": cfg, "storage_mb": db_size_mb(),
                                        "version": VERSION})
        if path == "/api/retention/run" and self.command == "POST":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            deleted = run_retention(c)
            audit(c, user["username"], "retention_run", f"deleted={deleted}")
            return self.send_json(200, {"deleted": deleted})
        if path == "/api/users":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            if self.command == "POST":
                d = self.body_json()
                if len(str(d.get("password", ""))) < 10:
                    return self.send_json(400, {"error": "Password must be at least 10 characters"})
                role = d.get("role") if d.get("role") in ("admin", "viewer") else "viewer"
                try:
                    cur = c.execute("INSERT INTO users(username,display_name,password_hash,role,created_at) "
                                    "VALUES(?,?,?,?,?)",
                                    (str(d["username"]).strip(), str(d.get("display_name", "")),
                                     hash_password(str(d["password"])), role, now_ts()))
                except sqlite3.IntegrityError:
                    return self.send_json(409, {"error": "Username already exists"})
                audit(c, user["username"], "user_created", d["username"])
                return self.send_json(201, {"id": cur.lastrowid})
            rows = [dict(r) for r in c.execute(
                "SELECT id,username,display_name,role,disabled,created_at FROM users ORDER BY id")]
            return self.send_json(200, {"users": rows})
        if path == "/api/audit":
            if user["role"] != "admin":
                return self.send_json(403, {"error": "Admin role required"})
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM audit ORDER BY ts DESC LIMIT 100")]
            return self.send_json(200, {"audit": rows})
        if path == "/api/export":
            total, events = search_events(
                c, q=params.get("q", ""), minutes=int(params.get("minutes", 60)),
                category=params.get("category", "All"), limit=200, offset=0)
            audit(c, user["username"], "export", params.get("format", "json"))
            if params.get("format") == "csv":
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(["id", "time", "host", "source_ip", "severity", "program",
                                 "category", "message", "raw"])
                for e in events:
                    writer.writerow([e["id"], e["time"], e["host"], e["source_ip"],
                                     e["severity_name"], e["program"], e["category"],
                                     e["message"], e["raw"]])
                return self.send_bytes(200, out.getvalue(), "text/csv",
                                       {"Content-Disposition": "attachment; filename=moslog-export.csv"})
            return self.send_bytes(200, json.dumps({"total": total, "events": events}, indent=2),
                                   "application/json",
                                   {"Content-Disposition": "attachment; filename=moslog-export.json"})
        return self.send_json(404, {"error": "Not found"})

    def stats(self, c):
        t = now_ts()
        day = t - 86400
        counters = counter_values(c)
        dropped = sum(v for k, v in counters.items() if k.startswith("dropped"))
        volume = []
        bucket = 3600
        start = int(day // bucket) * bucket
        rows = {int(r[0]): (r[1], r[2] or 0) for r in c.execute(
            "SELECT CAST(ts/3600 AS INTEGER)*3600 b, COUNT(*), SUM(severity<=3) FROM events "
            "WHERE ts>=? GROUP BY b", (day,))}
        for i in range(24):
            b = start + i * bucket
            count, errors = rows.get(b, (0, 0))
            volume.append({"bucket": b, "count": count, "errors": errors})
        streams = [{"category": r[0], "count": r[1], "per_min": round(r[1] / 60, 1)}
                   for r in c.execute("SELECT category, COUNT(*) FROM events WHERE ts>=? "
                                      "GROUP BY category ORDER BY COUNT(*) DESC", (t - 3600,))]
        top = [dict(r) for r in c.execute(
            "SELECT host, source_ip, COUNT(*) count FROM events WHERE ts>=? "
            "GROUP BY host, source_ip ORDER BY count DESC LIMIT 8", (day,))]
        last = c.execute("SELECT MAX(received_at) FROM events").fetchone()[0]
        return {
            "per_min": c.execute("SELECT COUNT(*) FROM events WHERE ts>=?", (t - 60,)).fetchone()[0],
            "today": c.execute("SELECT COUNT(*) FROM events WHERE ts>=?", (day,)).fetchone()[0],
            "errors_today": c.execute("SELECT COUNT(*) FROM events WHERE ts>=? AND severity<=3",
                                      (day,)).fetchone()[0],
            "open_alerts": c.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0],
            "storage_mb": db_size_mb(),
            "retention_days": int(get_setting(c, "retention_days") or 30),
            "volume": volume, "streams": streams, "top_sources": top,
            "dropped": dropped, "queued": _ingest_queue.qsize(),
            "collector_healthy": bool(last and t - last < 3600) or _ingest_queue.qsize() > 0,
            "counters": counters,
        }


def main():
    init_db()
    threading.Thread(target=writer_thread, daemon=True).start()
    threading.Thread(target=ingest_server, daemon=True).start()
    threading.Thread(target=retention_thread, daemon=True).start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"MosLog {VERSION} listening on {HOST}:{PORT}, ingest {INGEST_HOST}:{INGEST_PORT}",
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
