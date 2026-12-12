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
from urllib.parse import parse_qs, quote, urlparse

VERSION = "1.1.2"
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
    "report_email_enabled": "false",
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
_health_lock = threading.Lock()
_health_events = 0
_health_at = 0.0
_health_refreshing = False

# Aggregate cache: stats/dashboard/streams/report previews are expensive
# 24h scans on a million-event DB. Serve fresh/stale cached values instantly
# and refresh in the background (stale-while-revalidate), with a single
# compute lock so refreshes never stampede SQLite in parallel.
_aggregate_cache = {}
_aggregate_lock = threading.Lock()
_aggregate_compute_lock = threading.Lock()
STATS_CACHE_TTL = 30
DASHBOARD_CACHE_TTL = 60
STREAMS_CACHE_TTL = 30
REPORT_CACHE_TTL = 300

# Retention deletes in small committed batches and releases _db_lock between
# them, so an hourly cleanup can never starve the UI or ingest. The per-run
# cap is deliberately well above a busy home-lab hour (~31k events/hour was
# observed live) while still bounding any single run.
RETENTION_BATCH_SIZE = 1000
RETENTION_MAX_DELETE_PER_RUN = 100000
RETENTION_PAUSE_SECONDS = 0.1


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
    conn.execute("PRAGMA cache_size=-32768")
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def connect_readonly(timeout=2):
    """Read-only WAL connection that never takes _db_lock.

    SQLite WAL readers see a consistent snapshot without blocking the single
    writer, so health/login/root stay responsive while retention or ingest
    batches are running.
    """
    uri = "file:" + quote(DB_PATH) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA cache_size=-32768")
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def _refresh_health_count():
    global _health_events, _health_at, _health_refreshing
    try:
        conn = connect_readonly(timeout=30)
        try:
            events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        with _health_lock:
            _health_events, _health_at = events, time.time()
    except Exception:
        pass
    finally:
        with _health_lock:
            _health_refreshing = False


def health_payload():
    """Lock-free /healthz payload; count cached and refreshed in background.

    COUNT(*) over a million-row table must never run in the health request
    itself, and health checks every few seconds must not hammer SQLite.
    """
    global _health_refreshing
    now = time.time()
    with _health_lock:
        events, cached_at, refreshing = _health_events, _health_at, _health_refreshing
        if now - cached_at >= 30 and not refreshing:
            _health_refreshing = True
            refreshing = True
            threading.Thread(target=_refresh_health_count, daemon=True).start()
    return {"status": "ok", "version": VERSION, "events": events,
            "queued": _ingest_queue.qsize(),
            "uptime_s": int(now_ts() - _started)}


def _cache_copy(value):
    return json.loads(json.dumps(value))


def _aggregate_entry(key):
    return _aggregate_cache.setdefault(
        key, {"value": None, "at": 0.0, "refreshing": False,
              "retry_after": 0.0, "error": ""})


def _aggregate_refresh(key, producer, ttl):
    """Compute one aggregate in the background, serialised across keys."""
    with _aggregate_compute_lock:
        with _aggregate_lock:
            entry = _aggregate_entry(key)
            if entry["value"] is not None and time.time() - entry["at"] < ttl:
                entry["refreshing"] = False
                return
        try:
            value = producer()
        except Exception as exc:  # keep serving stale/placeholder
            with _aggregate_lock:
                entry = _aggregate_entry(key)
                entry["refreshing"] = False
                entry["retry_after"] = time.time() + 15
                entry["error"] = f"{type(exc).__name__}: {exc}"
            return
        with _aggregate_lock:
            entry = _aggregate_entry(key)
            entry["value"] = value
            entry["at"] = time.time()
            entry["refreshing"] = False
            entry["retry_after"] = 0.0
            entry["error"] = ""


def _aggregate_get(key, ttl, producer, placeholder):
    """Stale-while-revalidate aggregate lookup; never blocks on a scan."""
    now = time.time()
    start = False
    with _aggregate_lock:
        entry = _aggregate_entry(key)
        value, at, refreshing = entry["value"], entry["at"], entry["refreshing"]
        if now - at >= ttl and not refreshing and now >= entry["retry_after"]:
            entry["refreshing"] = True
            refreshing = True
            start = True
    if start:
        threading.Thread(target=_aggregate_refresh,
                         args=(key, producer, ttl), daemon=True).start()
    out = _cache_copy(value if value is not None else placeholder)
    if isinstance(out, dict):
        out["_cache"] = {"generated_at": at, "age_s": round(now - at, 1) if at else None,
                         "stale": bool(at and now - at >= ttl),
                         "refreshing": refreshing}
    return out


def _aggregate_peek(key, max_age):
    with _aggregate_lock:
        entry = _aggregate_entry(key)
        if entry["value"] is not None and time.time() - entry["at"] <= max_age:
            return _cache_copy(entry["value"])
    return None


def _aggregate_store(key, value):
    with _aggregate_lock:
        entry = _aggregate_entry(key)
        entry["value"] = _cache_copy(value)
        entry["at"] = time.time()
        entry["refreshing"] = False
        entry["error"] = ""


def _compute_readonly(fn):
    conn = connect_readonly(timeout=30)
    try:
        return fn(conn)
    finally:
        conn.close()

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
        CREATE TABLE IF NOT EXISTS report_definitions(
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, template TEXT NOT NULL,
          params TEXT NOT NULL DEFAULT '{}', schedule TEXT NOT NULL DEFAULT 'none',
          enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '',
          created_at REAL NOT NULL, last_run_at REAL NOT NULL DEFAULT 0,
          next_run_at REAL NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS report_runs(
          id INTEGER PRIMARY KEY, definition_id INTEGER, template TEXT NOT NULL,
          params TEXT NOT NULL DEFAULT '{}', format TEXT NOT NULL DEFAULT 'preview',
          status TEXT NOT NULL DEFAULT 'generated', event_count INTEGER NOT NULL DEFAULT 0,
          created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_report_runs_created ON report_runs(created_at DESC);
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
        # Yield the GIL/lock briefly between batches so a large ingest
        # backlog cannot monopolise _db_lock ahead of HTTP requests.
        time.sleep(0.01)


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


def db_effective_size_mb(c):
    """Storage actually in use: allocated pages minus freelist, plus WAL.

    Deleting rows moves pages onto SQLite's freelist; the main file does not
    shrink without VACUUM. Basing the storage cap on raw file size therefore
    never converges and (in v1.1.0) retention looped under the global lock
    deleting batch after batch. Used-page accounting converges as rows go.
    """
    page_size = c.execute("PRAGMA page_size").fetchone()[0]
    page_count = c.execute("PRAGMA page_count").fetchone()[0]
    freelist = c.execute("PRAGMA freelist_count").fetchone()[0]
    used = max(0, page_count - freelist) * page_size
    try:
        wal = os.path.getsize(DB_PATH + "-wal")
    except OSError:
        wal = 0
    return (used + wal) / (1024 * 1024)


def _retention_batch(limit, where, args):
    """Delete up to `limit` oldest matching events in one committed batch.

    Holds _db_lock only for this batch. Returns (deleted, effective_mb).
    """
    with _db_lock:
        c = connect()
        try:
            ids = [r[0] for r in c.execute(
                f"SELECT id FROM events {where} ORDER BY ts ASC LIMIT ?", (*args, limit))]
            if ids:
                _delete_events(c, ids)
                c.commit()
                try:
                    # PASSIVE never blocks waiting for readers, unlike the
                    # old TRUNCATE checkpoint inside the delete loop.
                    c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                except sqlite3.OperationalError:
                    pass
            return len(ids), db_effective_size_mb(c)
        finally:
            c.close()


def run_retention(batch_size=RETENTION_BATCH_SIZE,
                  max_delete=RETENTION_MAX_DELETE_PER_RUN,
                  pause_seconds=RETENTION_PAUSE_SECONDS,
                  sleep_fn=time.sleep, on_batch=None):
    """Bounded retention: age cap first, then storage cap, batch by batch.

    Each batch commits and releases _db_lock, then pauses, so HTTP and
    ingest interleave with cleanup. At most `max_delete` events are removed
    per run; any remainder is handled by the next hourly/manual run.
    `on_batch(deleted_so_far)` is called between batches, lock released.
    """
    batch_size = max(1, int(batch_size))
    max_delete = max(0, int(max_delete))
    with _db_lock:
        c = connect()
        try:
            cfg = all_settings(c)
        finally:
            c.close()
    try:
        days = max(1, int(cfg.get("retention_days") or 30))
    except (TypeError, ValueError):
        days = 30
    try:
        max_mb = max(1, int(cfg.get("max_storage_mb") or 2048))
    except (TypeError, ValueError):
        max_mb = 2048
    cutoff = now_ts() - days * 86400
    deleted = 0

    def note_batch():
        if on_batch is not None:
            on_batch(deleted)
        if pause_seconds:
            sleep_fn(pause_seconds)

    # Age-based retention, batched like everything else.
    while deleted < max_delete:
        limit = min(batch_size, max_delete - deleted)
        n, _eff = _retention_batch(limit, "WHERE ts<?", (cutoff,))
        if not n:
            break
        deleted += n
        if deleted < max_delete:
            note_batch()
        if n < limit:
            break

    # Storage-cap retention, based on effective (used-page) size.
    while deleted < max_delete:
        with _db_lock:
            c = connect()
            try:
                effective_mb = db_effective_size_mb(c)
            finally:
                c.close()
        if effective_mb <= max_mb:
            break
        limit = min(batch_size, max_delete - deleted)
        n, _eff = _retention_batch(limit, "", ())
        if not n:
            break
        deleted += n
        if deleted < max_delete:
            note_batch()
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
            run_retention()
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


# ------------------------------------------------------------------ reports
REPORT_TEMPLATES = [
    {"id": "summary", "name": "Daily / period summary",
     "description": "Totals, errors, alerts, streams, top sources and notable events."},
    {"id": "top", "name": "Top sources & programs",
     "description": "Busiest hosts, programs and host/program pairs."},
    {"id": "severity", "name": "Severity trend",
     "description": "Severity mix and error/warning trend over the period."},
    {"id": "alerts", "name": "Alert summary",
     "description": "Alerts by rule, status and severity, with recent alerts."},
    {"id": "auth", "name": "Authentication failures",
     "description": "Failed logins by user, source IP and host."},
    {"id": "firewall", "name": "Firewall / block activity",
     "description": "Blocked traffic by source, destination, port and action."},
]
REPORT_PRESETS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
REPORT_MAX_SPAN = 366 * 86400
REPORT_TOP_LIMIT = 20
REPORT_EVENT_LIMIT = 25


def can_manage_schedule(user):
    return bool(user) and user.get("role") == "admin"


def report_period(params):
    """Resolve preset/custom range to (ts_from, ts_to, label, notices)."""
    notices = []
    ts_to = parse_ts(params.get("to"), None) if params.get("to") else now_ts()
    if params.get("from"):
        ts_from = parse_ts(params.get("from"), ts_to - 86400)
        label = "Custom range"
    else:
        preset = str(params.get("preset", "24h"))
        span = REPORT_PRESETS.get(preset, 86400)
        ts_from = ts_to - span
        label = {"1h": "Last hour", "24h": "Last 24 hours",
                 "7d": "Last 7 days", "30d": "Last 30 days"}.get(preset, "Last 24 hours")
    if ts_from > ts_to:
        ts_from, ts_to = ts_to, ts_from
        notices.append("Start was after end; the range was swapped.")
    if ts_to - ts_from > REPORT_MAX_SPAN:
        ts_from = ts_to - REPORT_MAX_SPAN
        notices.append("Range limited to 366 days to keep the report bounded.")
    return ts_from, ts_to, label, notices


def report_where(c, params, ts_from, ts_to, extra=()):
    """Shared bounded WHERE builder reusing MosLog query syntax."""
    where, args, terms = parse_query(str(params.get("q", "") or "")[:500])
    where += ["events.ts>=?", "events.ts<=?"]
    args += [ts_from, ts_to]
    category = str(params.get("category", "") or "")
    if category and category != "All":
        if category == "Errors":
            where.append("events.severity<=3")
        else:
            where.append("events.category=?")
            args.append(category)
    for key, col in (("host", "host"), ("program", "program")):
        val = str(params.get(key, "") or "").strip()[:200]
        if val:
            # Exact match so the (host,ts)/(program,ts) indexes apply; a
            # %substring% LIKE forced a full scan of the period on every
            # aggregation and could hold up the whole UI on a large DB.
            where.append(f"events.{col}=?")
            args.append(val)
    sev = params.get("max_severity")
    if sev not in (None, ""):
        try:
            where.append("events.severity<=?")
            args.append(max(0, min(7, int(sev))))
        except (TypeError, ValueError):
            pass
    for sql, val in extra:
        where.append(sql)
        if val is not None:
            args.append(val)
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
                where.append("(events.message LIKE ? OR events.raw LIKE ?)")
                args.extend([f"%{t}%"] * 2)
    return join, " WHERE " + " AND ".join(where), args


def _top(c, join, clause, args, expr, limit=REPORT_TOP_LIMIT):
    rows = c.execute(
        f"SELECT {expr} AS label, COUNT(*) AS n FROM events{join}{clause} "
        f"GROUP BY label ORDER BY n DESC, label LIMIT ?", args + [limit + 1]).fetchall()
    total_groups = c.execute(
        f"SELECT COUNT(DISTINCT {expr}) FROM events{join}{clause}", args).fetchone()[0]
    out = [{"label": str(r[0]) if r[0] not in (None, "") else "(unknown)", "count": r[1]}
           for r in rows[:limit]]
    note = ""
    if total_groups > limit:
        note = f"Showing top {limit} of {total_groups} groups."
    return out, note


def _notable(c, join, clause, args, extra_sql="", limit=REPORT_EVENT_LIMIT):
    rows = c.execute(
        f"SELECT events.* FROM events{join}{clause}{extra_sql} "
        "ORDER BY events.severity ASC, events.ts DESC LIMIT ?", args + [limit + 1]).fetchall()
    events = [event_dict(r) for r in rows[:limit]]
    return events, len(rows) > limit


def _trend(c, join, clause, args, ts_from, ts_to):
    span = max(60, ts_to - ts_from)
    for bucket, fmt in ((3600, "%m-%d %H:00"), (86400, "%Y-%m-%d"), (7 * 86400, "%Y-%m-%d")):
        if span / bucket <= 60:
            break
    rows = c.execute(
        f"SELECT CAST((events.ts-?)/? AS INTEGER) b, COUNT(*), "
        f"SUM(events.severity<=3), SUM(events.severity=4) FROM events{join}{clause} "
        "GROUP BY b ORDER BY b", [ts_from, bucket] + args).fetchall()
    by_bucket = {int(r[0]): r for r in rows}
    out = []
    for i in range(int(span // bucket) + 1):
        r = by_bucket.get(i)
        label = datetime.fromtimestamp(ts_from + i * bucket, timezone.utc).strftime(fmt)
        out.append({"label": label, "count": r[1] if r else 0,
                    "errors": (r[2] or 0) if r else 0, "warnings": (r[3] or 0) if r else 0})
    return out


def build_report(c, params):
    template = str(params.get("template", "summary"))
    if template not in {t["id"] for t in REPORT_TEMPLATES}:
        template = "summary"
    ts_from, ts_to, period_label, notices = report_period(params)
    if template == "summary" and not str(params.get("q", "") or "").strip() \
            and str(params.get("category", "") or "") in ("", "All") \
            and not str(params.get("host", "") or "").strip() \
            and not str(params.get("program", "") or "").strip() \
            and str(params.get("max_severity", "") or "") == "":
        return build_summary_report_fast(c, params, ts_from, ts_to,
                                         period_label, notices)
    extra = []
    if template == "auth":
        extra = [("(events.category='Auth' OR events.message LIKE '%failed password%' "
                  "OR events.message LIKE '%authentication failure%' "
                  "OR events.message LIKE '%Failed login%')", None)]
    elif template == "firewall":
        extra = [("(events.category='Firewall' OR events.message LIKE '%block%')", None)]
    join, clause, args = report_where(c, params, ts_from, ts_to, extra)
    total = c.execute(f"SELECT COUNT(*) FROM events{join}{clause}", args).fetchone()[0]
    errors = c.execute(f"SELECT COUNT(*) FROM events{join}{clause} AND events.severity<=3",
                       args).fetchone()[0]
    warnings = c.execute(f"SELECT COUNT(*) FROM events{join}{clause} AND events.severity=4",
                         args).fetchone()[0]
    sources = c.execute(f"SELECT COUNT(DISTINCT events.host) FROM events{join}{clause}",
                        args).fetchone()[0]
    alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE created_at>=? AND created_at<=?",
                       (ts_from, ts_to)).fetchone()[0]
    open_alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
    cards = [
        {"label": "Events in period", "value": total},
        {"label": "Errors (error and above)", "value": errors},
        {"label": "Warnings", "value": warnings},
        {"label": "Distinct hosts", "value": sources},
        {"label": "Alerts in period", "value": alerts},
        {"label": "Open alerts now", "value": open_alerts},
    ]
    sections = []

    def bars(title, rows, note=""):
        sections.append({"title": title, "kind": "bars", "rows": rows, "note": note})

    def table(title, columns, rows, note=""):
        sections.append({"title": title, "kind": "table", "columns": columns,
                         "rows": rows, "note": note})

    def events_section(title, evts, truncated):
        table(title, ["Time (UTC)", "Severity", "Host", "Program", "Message"],
              [[e["time"], e["severity_name"], e["host"] or e["source_ip"],
                e["program"], e["message"][:300]] for e in evts],
              f"Showing {len(evts)} notable events (most severe first); "
              "more matched but are not listed." if truncated else "")

    if total == 0 and template != "alerts":
        notices.append("No events matched this period and filters.")
    if template == "summary":
        rows, note = _top(c, join, clause, args, "events.category")
        bars("Events by stream", rows, note)
        rows, note = _top(c, join, clause, args, "events.host", 10)
        bars("Top sources", rows, note)
        sev_rows = [{"label": SEVERITIES[r[0]], "count": r[1]} for r in c.execute(
            f"SELECT events.severity, COUNT(*) FROM events{join}{clause} "
            "GROUP BY events.severity ORDER BY events.severity", args)]
        bars("Events by severity", sev_rows)
        trend = _trend(c, join, clause, args, ts_from, ts_to)
        table("Volume trend", ["Bucket (UTC)", "Events", "Errors", "Warnings"],
              [[t["label"], t["count"], t["errors"], t["warnings"]] for t in trend])
        evts, trunc = _notable(c, join, clause, args, " AND events.severity<=4")
        events_section("Notable events", evts, trunc)
    elif template == "top":
        for title, expr in (("Top sources (hosts)", "events.host"),
                            ("Top programs", "events.program"),
                            ("Top streams", "events.category"),
                            ("Top source IPs", "events.source_ip")):
            rows, note = _top(c, join, clause, args, expr)
            bars(title, rows, note)
        pairs = c.execute(
            f"SELECT events.host, events.program, COUNT(*) n FROM events{join}{clause} "
            "GROUP BY events.host, events.program ORDER BY n DESC LIMIT ?",
            args + [REPORT_TOP_LIMIT]).fetchall()
        table("Top host / program pairs", ["Host", "Program", "Events"],
              [[r[0] or "(unknown)", r[1] or "(unknown)", r[2]] for r in pairs])
    elif template == "severity":
        sev_rows = []
        for sev in range(8):
            n = c.execute(f"SELECT COUNT(*) FROM events{join}{clause} AND events.severity=?",
                          args + [sev]).fetchone()[0]
            sev_rows.append({"label": f"{sev} {SEVERITIES[sev]}", "count": n})
        bars("Events by severity", sev_rows)
        trend = _trend(c, join, clause, args, ts_from, ts_to)
        table("Severity trend", ["Bucket (UTC)", "Events", "Errors", "Warnings"],
              [[t["label"], t["count"], t["errors"], t["warnings"]] for t in trend])
        err_clause_args = args
        rows, note = _top(c, join, clause + " AND events.severity<=3", err_clause_args,
                          "events.program", 10)
        bars("Top error programs", rows, note)
        rows, note = _top(c, join, clause + " AND events.severity<=3", err_clause_args,
                          "events.host", 10)
        bars("Top error hosts", rows, note)
        evts, trunc = _notable(c, join, clause, args, " AND events.severity<=3")
        events_section("Most severe events", evts, trunc)
    elif template == "alerts":
        for title, col in (("Alerts by rule", "rule_name"), ("Alerts by status", "status"),
                           ("Alerts by severity", "severity")):
            rows = [{"label": str(r[0]), "count": r[1]} for r in c.execute(
                f"SELECT {col}, COUNT(*) FROM alerts WHERE created_at>=? AND created_at<=? "
                f"GROUP BY {col} ORDER BY COUNT(*) DESC LIMIT ?", (ts_from, ts_to, REPORT_TOP_LIMIT))]
            bars(title, rows)
        recent = c.execute(
            "SELECT created_at, severity, status, title, event_count, acknowledged_by "
            "FROM alerts WHERE created_at>=? AND created_at<=? ORDER BY created_at DESC LIMIT ?",
            (ts_from, ts_to, REPORT_EVENT_LIMIT + 1)).fetchall()
        table("Recent alerts", ["Time (UTC)", "Severity", "Status", "Alert", "Events", "Ack by"],
              [[iso(r[0]), r[1], r[2], r[3], r[4], r[5] or ""] for r in recent[:REPORT_EVENT_LIMIT]],
              "Showing the most recent alerts; more matched but are not listed."
              if len(recent) > REPORT_EVENT_LIMIT else "")
        if alerts == 0:
            notices.append("No alerts were raised in this period.")
    elif template == "auth":
        for title, expr in (("Failures by user", "json_extract(events.fields,'$.user')"),
                            ("Failures by source IP", "json_extract(events.fields,'$.src_ip')"),
                            ("Failures by host", "events.host"),
                            ("Failures by program", "events.program")):
            try:
                rows, note = _top(c, join, clause, args, expr, 15)
            except sqlite3.OperationalError:
                rows, note = [], "Parsed field not available."
            bars(title, [r for r in rows if r["label"] != "(unknown)"] or rows, note)
        trend = _trend(c, join, clause, args, ts_from, ts_to)
        table("Authentication failure trend", ["Bucket (UTC)", "Events", "Errors", "Warnings"],
              [[t["label"], t["count"], t["errors"], t["warnings"]] for t in trend])
        evts, trunc = _notable(c, join, clause, args)
        events_section("Recent / notable authentication events", evts, trunc)
    elif template == "firewall":
        for title, expr in (("Activity by action", "json_extract(events.fields,'$.action')"),
                            ("Top source IPs", "json_extract(events.fields,'$.src_ip')"),
                            ("Top destination IPs", "json_extract(events.fields,'$.dst_ip')"),
                            ("Top destination ports", "json_extract(events.fields,'$.dst_port')"),
                            ("Activity by host", "events.host")):
            try:
                rows, note = _top(c, join, clause, args, expr, 15)
            except sqlite3.OperationalError:
                rows, note = [], "Parsed field not available."
            bars(title, [r for r in rows if r["label"] != "(unknown)"] or rows, note)
        trend = _trend(c, join, clause, args, ts_from, ts_to)
        table("Firewall activity trend", ["Bucket (UTC)", "Events", "Errors", "Warnings"],
              [[t["label"], t["count"], t["errors"], t["warnings"]] for t in trend])
        evts, trunc = _notable(c, join, clause, args)
        events_section("Notable firewall events", evts, trunc)
    filters = {k: str(params.get(k, "") or "") for k in
               ("category", "host", "program", "max_severity", "q")}
    title = next(t["name"] for t in REPORT_TEMPLATES if t["id"] == template)
    return {
        "template": template, "title": title, "period_label": period_label,
        "from": iso(ts_from)[:19] + "Z", "to": iso(ts_to)[:19] + "Z",
        "generated_at": iso(now_ts())[:19] + "Z",
        "filters": filters, "cards": cards, "sections": sections,
        "notices": notices, "event_count": total, "version": VERSION,
    }


def report_csv(report):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["MosLog report", report["title"]])
    w.writerow(["Period", report["period_label"], report["from"], report["to"]])
    w.writerow(["Generated (UTC)", report["generated_at"]])
    w.writerow(["Filters", json.dumps(report["filters"])])
    w.writerow([])
    w.writerow(["Summary", "Value"])
    for card in report["cards"]:
        w.writerow([card["label"], card["value"]])
    for note in report["notices"]:
        w.writerow(["Notice", note])
    for section in report["sections"]:
        w.writerow([])
        w.writerow([section["title"]])
        if section["kind"] == "bars":
            w.writerow(["Label", "Count"])
            for r in section["rows"]:
                w.writerow([r["label"], r["count"]])
        else:
            w.writerow(section["columns"])
            for r in section["rows"]:
                w.writerow(list(r))
        if section.get("note"):
            w.writerow(["Note", section["note"]])
    return out.getvalue()


def _png_rgb_thumbnail(path, size=96):
    """Decode the bundled RGB PNG and downsample it for PDF embedding."""
    import struct
    import zlib
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos, idat, width, height, colour = 8, b"", 0, 0, 2
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, colour = struct.unpack(">IIBB", chunk[:10])
            if depth != 8 or colour not in (2, 6):
                return None
        elif kind == b"IDAT":
            idat += chunk
        pos += 12 + length
    bpp = 3 if colour == 2 else 4
    raw = zlib.decompress(idat)
    stride = width * bpp
    rows, prev, offset = [], bytearray(stride), 0
    for _y in range(height):
        filt = raw[offset]
        line = bytearray(raw[offset + 1:offset + 1 + stride])
        offset += 1 + stride
        for i in range(stride):
            left = line[i - bpp] if i >= bpp else 0
            up = prev[i]
            up_left = prev[i - bpp] if i >= bpp else 0
            if filt == 1:
                line[i] = (line[i] + left) & 255
            elif filt == 2:
                line[i] = (line[i] + up) & 255
            elif filt == 3:
                line[i] = (line[i] + (left + up) // 2) & 255
            elif filt == 4:
                p = left + up - up_left
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - up_left)
                pred = left if pa <= pb and pa <= pc else (up if pb <= pc else up_left)
                line[i] = (line[i] + pred) & 255
        rows.append(bytes(line))
        prev = line
    out = bytearray()
    for y in range(size):
        src = rows[min(height - 1, y * height // size)]
        for x in range(size):
            i = min(width - 1, x * width // size) * bpp
            out += src[i:i + 3]
    return size, size, bytes(out)


def _pdf_escape(text):
    s = str(text).encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text, width):
    words, lines, cur = str(text).split(), [], ""
    for word in words:
        while len(word) > width:
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(word[:width])
            word = word[width:]
        if len(cur) + len(word) + 1 > width:
            lines.append(cur)
            cur = word
        else:
            cur = (cur + " " + word).strip()
    if cur or not lines:
        lines.append(cur)
    return lines


def report_pdf(report):
    """Small stdlib PDF writer: A4, paginated, branded, no silent truncation."""
    import zlib
    page_w, page_h, margin = 595, 842, 42
    pages, ops = [], []
    y = [page_h - margin]

    def new_page():
        nonlocal ops
        if ops:
            pages.append(ops)
        ops = []
        y[0] = page_h - margin
        header()

    def ensure(height):
        if y[0] - height < margin + 18:
            new_page()

    def text(x, yy, s, size=10, bold=False, colour="0.06 0.09 0.16"):
        font = "F2" if bold else "F1"
        ops.append(f"BT /{font} {size} Tf {colour} rg {x:.1f} {yy:.1f} Td "
                   f"({_pdf_escape(s)}) Tj ET")

    def header():
        ops.append("0.05 0.58 0.53 rg 0 800 595 42 re f")
        try:
            ops.append("q 30 0 0 30 42 806 cm /Im1 Do Q")
        except Exception:
            pass
        text(80, 820, "MosLog", 16, True, "1 1 1")
        text(80, 807, "Mo's Log Centre", 8, False, "0.85 0.95 0.93")
        text(430, 814, f"v{VERSION}", 9, False, "1 1 1")
        y[0] = 782

    def line(s, size=10, bold=False, indent=0, colour="0.06 0.09 0.16", gap=4):
        width = max(20, int((page_w - 2 * margin - indent) / (size * 0.52)))
        for part in _wrap(s, width):
            ensure(size + gap)
            text(margin + indent, y[0], part, size, bold, colour)
            y[0] -= size + gap

    header()
    line(report["title"], 19, True, gap=6)
    line(f"Period: {report['period_label']}  {report['from']} to {report['to']}", 9)
    active = {k: v for k, v in report["filters"].items() if v}
    line("Filters: " + (", ".join(f"{k}={v}" for k, v in active.items()) or "none"), 9)
    line(f"Generated (UTC): {report['generated_at']}", 9)
    y[0] -= 6
    line("Summary", 13, True, gap=6)
    for card in report["cards"]:
        ensure(16)
        text(margin, y[0], str(card["label"]), 10)
        text(page_w - margin - 90, y[0], f"{card['value']:,}", 10, True)
        y[0] -= 16
    for note in report["notices"]:
        line("Notice: " + note, 9, False, colour="0.55 0.35 0.05")
    for section in report["sections"]:
        y[0] -= 8
        ensure(30)
        line(section["title"], 13, True, gap=6)
        if not section["rows"]:
            line("No data for this section in the selected period.", 9,
                 colour="0.39 0.45 0.55")
        elif section["kind"] == "bars":
            max_n = max(1, max(r["count"] for r in section["rows"]))
            for r in section["rows"]:
                ensure(17)
                label = str(r["label"])
                if len(label) > 42:
                    label = label[:39] + "..."
                text(margin, y[0], label, 9)
                bar_x, bar_w = margin + 215, 205
                ops.append(f"0.90 0.93 0.95 rg {bar_x} {y[0] - 2:.1f} {bar_w} 9 re f")
                ops.append(f"0.05 0.58 0.53 rg {bar_x} {y[0] - 2:.1f} "
                           f"{max(2, bar_w * r['count'] / max_n):.1f} 9 re f")
                text(bar_x + bar_w + 8, y[0], f"{r['count']:,}", 9, True)
                y[0] -= 17
        else:
            cols = section["columns"]
            weights = []
            for i, col in enumerate(cols):
                longest = max([len(str(col))] + [len(str(r[i])) for r in section["rows"][:50]])
                weights.append(min(46, max(8, longest)))
            total_w = page_w - 2 * margin
            widths = [total_w * w / sum(weights) for w in weights]
            ensure(18)
            x = margin
            for i, col in enumerate(cols):
                text(x, y[0], str(col)[:int(widths[i] / 4.6)], 8, True,
                     "0.39 0.45 0.55")
                x += widths[i]
            y[0] -= 6
            ops.append(f"0.85 0.88 0.91 RG {margin} {y[0]:.1f} m "
                       f"{page_w - margin} {y[0]:.1f} l S")
            y[0] -= 12
            for row in section["rows"]:
                wrapped = [_wrap(str(row[i]), max(6, int(widths[i] / 4.4)))
                           for i in range(len(cols))]
                height = max(len(w) for w in wrapped) * 11 + 4
                ensure(height)
                x = margin
                for i, cell_lines in enumerate(wrapped):
                    for j, part in enumerate(cell_lines):
                        text(x, y[0] - j * 11, part, 8.5)
                    x += widths[i]
                y[0] -= height
        if section.get("note"):
            line("Note: " + section["note"], 8.5, colour="0.39 0.45 0.55")
    if ops:
        pages.append(ops)
    # Assemble objects: 1 catalog, 2 pages, 3/4 fonts, 5 image, then page/content pairs.
    icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.png")
    try:
        thumb = _png_rgb_thumbnail(icon_path)
    except Exception:
        thumb = None
    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{6 + i * 2} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    if thumb:
        w, h, rgb = thumb
        stream = zlib.compress(rgb)
        objects.append(f"<< /Type /XObject /Subtype /Image /Width {w} /Height {h} "
                       f"/ColorSpace /DeviceRGB /BitsPerComponent 8 "
                       f"/Filter /FlateDecode /Length {len(stream)} >>".encode()
                       + b"\nstream\n" + stream + b"\nendstream")
    else:
        objects.append(b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 "
                       b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>"
                       b"\nstream\n\x0d\x94\x88\nendstream")
    for i, page_ops in enumerate(pages):
        footer = (f"BT /F1 8 Tf 0.39 0.45 0.55 rg {margin} 26 Td "
                  f"(MosLog report - page {i + 1} of {len(pages)}) Tj ET")
        content = ("\n".join(page_ops + [footer])).encode("latin-1", "replace")
        stream = zlib.compress(content)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> "
            f"/XObject << /Im1 5 0 R >> >> /Contents {7 + i * 2} 0 R >>".encode())
        objects.append(f"<< /Length {len(stream)} /Filter /FlateDecode >>".encode()
                       + b"\nstream\n" + stream + b"\nendstream")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


def next_report_run(schedule, from_ts=None):
    t = from_ts or now_ts()
    if schedule == "daily":
        return t + 86400
    if schedule == "weekly":
        return t + 7 * 86400
    return 0


def run_due_reports(c):
    """Generate due scheduled reports in-app. Email delivery stays off."""
    ran = 0
    for d in c.execute("SELECT * FROM report_definitions WHERE enabled=1 "
                       "AND schedule IN ('daily','weekly') AND next_run_at>0 AND next_run_at<=?",
                       (now_ts(),)).fetchall():
        params = json.loads(d["params"] or "{}")
        params["template"] = d["template"]
        report = build_report(c, params)
        c.execute("INSERT INTO report_runs(definition_id,template,params,format,status,"
                  "event_count,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                  (d["id"], d["template"], json.dumps(params), "scheduled", "generated",
                   report["event_count"], "scheduler", now_ts()))
        c.execute("UPDATE report_definitions SET last_run_at=?, next_run_at=? WHERE id=?",
                  (now_ts(), next_report_run(d["schedule"]), d["id"]))
        audit(c, "scheduler", "report_generated", d["name"])
        ran += 1
    return ran


def report_scheduler_thread():
    while True:
        time.sleep(300)
        try:
            with _db_lock, connect() as c:
                run_due_reports(c)
        except Exception:
            pass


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
# ------------------------------------------------------- index probes
# GROUP BY over a 24h window forces a table lookup per event (severity,
# category, host... are not in the ts index), which read gigabytes from
# disk on a million-event DB. Counting index ranges instead is index-only:
# (ts), (severity,ts), (category,ts), (host,ts) and (program,ts) indexes
# answer these counts by scanning compact index entries sequentially.
def _probe_count(c, index, where, args):
    return c.execute(f"SELECT COUNT(*) FROM events INDEXED BY {index} WHERE {where}",
                     args).fetchone()[0]


def _count_ts(c, ts_from, ts_to=None):
    if ts_to is None:
        return _probe_count(c, "idx_events_ts", "ts>=?", (ts_from,))
    return _probe_count(c, "idx_events_ts", "ts>=? AND ts<=?", (ts_from, ts_to))


def _count_severity(c, severity, ts_from, ts_to=None):
    if ts_to is None:
        return _probe_count(c, "idx_events_sev_ts", "severity=? AND ts>=?",
                            (severity, ts_from))
    return _probe_count(c, "idx_events_sev_ts",
                        "severity=? AND ts>=? AND ts<=?", (severity, ts_from, ts_to))


def _count_errors(c, ts_from, ts_to=None):
    return sum(_count_severity(c, sev, ts_from, ts_to) for sev in range(4))


def _distinct_values(c, column, index, limit=201):
    return [r[0] for r in c.execute(
        f"SELECT DISTINCT {column} FROM events INDEXED BY {index} "
        f"ORDER BY {column} LIMIT ?", (limit,))]


def _top_by_dimension(c, column, index, ts_from, ts_to=None, limit=10):
    """Top values of host/program/category/source_ip via index probes."""
    if column == "host":
        values = [r[0] for r in c.execute(
            "SELECT source FROM seen_sources ORDER BY event_count DESC LIMIT 201")]
        if "" not in values:
            values.append("")
    else:
        values = _distinct_values(c, column, index)
    if len(values) > 200:
        # Too many distinct values to probe; fall back to GROUP BY.
        clause = "ts>=?" + (" AND ts<=?" if ts_to is not None else "")
        args = (ts_from,) if ts_to is None else (ts_from, ts_to)
        rows = c.execute(
            f"SELECT {column}, COUNT(*) n FROM events WHERE {clause} "
            f"GROUP BY {column} ORDER BY n DESC LIMIT ?", args + (limit,)).fetchall()
        return [(r[0], r[1]) for r in rows]
    out = []
    for value in values:
        if ts_to is None:
            n = _probe_count(c, index, f"{column}=? AND ts>=?", (value, ts_from))
        else:
            n = _probe_count(c, index, f"{column}=? AND ts>=? AND ts<=?",
                             (value, ts_from, ts_to))
        if n:
            out.append((value, n))
    out.sort(key=lambda x: (-x[1], str(x[0])))
    return out[:limit]


def build_summary_report_fast(c, params, ts_from, ts_to, period_label, notices):
    """Unfiltered summary report via index probes (accurate, no table scans)."""
    total = _count_ts(c, ts_from, ts_to)
    errors = _count_errors(c, ts_from, ts_to)
    warnings = _count_severity(c, 4, ts_from, ts_to)
    host_counts = _top_by_dimension(c, "host", "idx_events_host_ts",
                                    ts_from, ts_to, limit=100000)
    sources = len(host_counts)
    alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE created_at>=? AND created_at<=?",
                       (ts_from, ts_to)).fetchone()[0]
    open_alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
    cards = [
        {"label": "Events in period", "value": total},
        {"label": "Errors (error and above)", "value": errors},
        {"label": "Warnings", "value": warnings},
        {"label": "Distinct hosts", "value": sources},
        {"label": "Alerts in period", "value": alerts},
        {"label": "Open alerts now", "value": open_alerts},
    ]
    sections = []

    def bars(title, rows, note=""):
        sections.append({"title": title, "kind": "bars", "rows": rows, "note": note})

    def table(title, columns, rows, note=""):
        sections.append({"title": title, "kind": "table", "columns": columns,
                         "rows": rows, "note": note})

    if total == 0:
        notices = notices + ["No events matched this period and filters."]
    cat_counts = _top_by_dimension(c, "category", "idx_events_cat_ts",
                                   ts_from, ts_to, limit=REPORT_TOP_LIMIT)
    bars("Events by stream",
         [{"label": v or "(unknown)", "count": n} for v, n in cat_counts])
    bars("Top sources",
         [{"label": v or "(unknown)", "count": n} for v, n in host_counts[:10]],
         f"Showing top 10 of {sources} groups." if sources > 10 else "")
    bars("Events by severity",
         [{"label": SEVERITIES[sev],
           "count": _count_severity(c, sev, ts_from, ts_to)} for sev in range(8)])
    span = max(60, ts_to - ts_from)
    for bucket, fmt in ((3600, "%m-%d %H:00"), (86400, "%Y-%m-%d"),
                        (7 * 86400, "%Y-%m-%d")):
        if span / bucket <= 60:
            break
    trend_rows = []
    for i in range(int(span // bucket) + 1):
        b_from = ts_from + i * bucket
        b_to = min(ts_to, b_from + bucket - 0.001)
        if b_from > ts_to:
            break
        label = datetime.fromtimestamp(b_from, timezone.utc).strftime(fmt)
        trend_rows.append([label, _count_ts(c, b_from, b_to),
                           _count_errors(c, b_from, b_to),
                           _count_severity(c, 4, b_from, b_to)])
    table("Volume trend", ["Bucket (UTC)", "Events", "Errors", "Warnings"], trend_rows)
    notable = []
    for sev in range(5):
        notable.extend(c.execute(
            "SELECT * FROM events INDEXED BY idx_events_sev_ts "
            "WHERE severity=? AND ts>=? AND ts<=? ORDER BY ts DESC LIMIT ?",
            (sev, ts_from, ts_to, REPORT_EVENT_LIMIT + 1)).fetchall())
    notable.sort(key=lambda r: (r["severity"], -r["ts"]))
    truncated = len(notable) > REPORT_EVENT_LIMIT
    evts = [event_dict(r) for r in notable[:REPORT_EVENT_LIMIT]]
    table("Notable events", ["Time (UTC)", "Severity", "Host", "Program", "Message"],
          [[e["time"], e["severity_name"], e["host"] or e["source_ip"],
            e["program"], e["message"][:300]] for e in evts],
          f"Showing {len(evts)} notable events (most severe first); "
          "more matched but are not listed." if truncated else "")
    filters = {k: str(params.get(k, "") or "") for k in
               ("category", "host", "program", "max_severity", "q")}
    return {
        "template": "summary", "title": "Daily / period summary",
        "period_label": period_label,
        "from": iso(ts_from)[:19] + "Z", "to": iso(ts_to)[:19] + "Z",
        "generated_at": iso(now_ts())[:19] + "Z",
        "filters": filters, "cards": cards, "sections": sections,
        "notices": notices, "event_count": total, "version": VERSION,
    }


# ------------------------------------------------------------- aggregates
def compute_stats(c):
    """24h stats via index-only count probes (cached by cached_stats)."""
    t = now_ts()
    day = t - 86400
    counters = counter_values(c)
    dropped = sum(v for k, v in counters.items() if k.startswith("dropped"))
    bucket = 3600
    start = int(t // bucket) * bucket - 23 * bucket
    volume = []
    for i in range(24):
        b = start + i * bucket
        volume.append({"bucket": b,
                       "count": _count_ts(c, b, b + bucket - 0.001),
                       "errors": _count_errors(c, b, b + bucket - 0.001)})
    streams = [{"category": v, "count": n, "per_min": round(n / 60, 1)}
               for v, n in _top_by_dimension(c, "category", "idx_events_cat_ts",
                                             t - 3600, limit=50)]
    top = []
    for host, n in _top_by_dimension(c, "host", "idx_events_host_ts", day, limit=8):
        row = c.execute("SELECT source_ip FROM events INDEXED BY idx_events_host_ts "
                        "WHERE host=? ORDER BY ts DESC LIMIT 1", (host,)).fetchone()
        top.append({"host": host, "source_ip": row[0] if row else "", "count": n})
    last_row = c.execute("SELECT received_at FROM events ORDER BY id DESC LIMIT 1").fetchone()
    last = last_row[0] if last_row else None
    return {
        "per_min": _count_ts(c, t - 60),
        "today": _count_ts(c, day),
        "errors_today": _count_errors(c, day),
        "open_alerts": c.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0],
        "storage_mb": db_size_mb(),
        "retention_days": int(get_setting(c, "retention_days") or 30),
        "volume": volume, "streams": streams, "top_sources": top,
        "dropped": dropped, "queued": _ingest_queue.qsize(),
        "collector_healthy": bool(last and t - last < 3600) or _ingest_queue.qsize() > 0,
        "counters": counters,
    }

def _placeholder_stats():
    return {"per_min": 0, "today": 0, "errors_today": 0, "open_alerts": 0,
            "storage_mb": db_size_mb(), "retention_days": 30,
            "volume": [{"bucket": 0, "count": 0, "errors": 0}] * 24,
            "streams": [], "top_sources": [], "dropped": 0,
            "queued": _ingest_queue.qsize(), "collector_healthy": False,
            "counters": {}}


def cached_stats():
    return _aggregate_get("stats", STATS_CACHE_TTL,
                          lambda: _compute_readonly(compute_stats),
                          _placeholder_stats())


def compute_streams(c):
    since = now_ts() - 3600
    rows = c.execute("SELECT category, COUNT(*) n, SUM(severity<=3) errors, "
                     "COUNT(DISTINCT host) sources FROM events WHERE ts>=? "
                     "GROUP BY category ORDER BY n DESC", (since,)).fetchall()
    return {"streams": [
        {"category": r[0], "count": r[1], "per_min": round(r[1] / 60, 1),
         "errors": r[2] or 0, "sources": r[3]} for r in rows]}


def cached_streams():
    return _aggregate_get("streams", STREAMS_CACHE_TTL,
                          lambda: _compute_readonly(compute_streams),
                          {"streams": []})


def compute_dashboard(c, minutes=1440):
    since = now_ts() - minutes * 60
    severities = [{"severity": sev, "severity_name": SEVERITIES[sev],
                   "count": _count_severity(c, sev, since)} for sev in range(8)]
    severities = [row for row in severities if row["count"]]
    return {
        "top_sources": [{"host": v, "count": n} for v, n in
                        _top_by_dimension(c, "host", "idx_events_host_ts", since)],
        "top_programs": [{"program": v, "count": n} for v, n in
                         _top_by_dimension(c, "program", "idx_events_prog_ts", since)],
        "severities": severities,
        "streams": [{"category": v, "count": n} for v, n in
                    _top_by_dimension(c, "category", "idx_events_cat_ts", since,
                                      limit=50)]}

def cached_dashboard(minutes=1440):
    minutes = max(1, min(43200, int(minutes or 1440)))
    return _aggregate_get(
        f"dashboard:{minutes}", DASHBOARD_CACHE_TTL,
        lambda: _compute_readonly(lambda c: compute_dashboard(c, minutes)),
        {"top_sources": [], "top_programs": [], "severities": [], "streams": []})


def _report_cache_key(params):
    keys = ("template", "preset", "from", "to", "category", "host",
            "program", "max_severity", "q")
    norm = {k: str(params.get(k, "") or "") for k in keys}
    if not norm["template"]:
        norm["template"] = "summary"
    if not norm["from"] and not norm["preset"]:
        norm["preset"] = "24h"
    return "report:" + json.dumps(norm, sort_keys=True)


def _placeholder_report(params):
    template = str(params.get("template", "summary") or "summary")
    return {"template": template, "title": "Generating report…",
            "period_label": "", "from": "", "to": "", "generated_at": "",
            "filters": {}, "cards": [], "sections": [], "notices": [],
            "event_count": 0, "version": VERSION, "refreshing": True}


def cached_report(params):
    params = dict(params or {})
    return _aggregate_get(
        _report_cache_key(params), REPORT_CACHE_TTL,
        lambda: _compute_readonly(lambda c: build_report(c, params)),
        _placeholder_report(params))


def prewarm_aggregates():
    """Warm the expensive aggregates sequentially after startup.

    Runs in its own thread; requests meanwhile serve placeholders/stale
    values instantly instead of queueing behind 24h scans.
    """
    jobs = [
        ("stats", STATS_CACHE_TTL, lambda: _compute_readonly(compute_stats)),
        ("dashboard:1440", DASHBOARD_CACHE_TTL,
         lambda: _compute_readonly(lambda c: compute_dashboard(c, 1440))),
        ("streams", STREAMS_CACHE_TTL, lambda: _compute_readonly(compute_streams)),
    ]
    for key, ttl, producer in jobs:
        with _aggregate_lock:
            entry = _aggregate_entry(key)
            if entry["value"] is not None and time.time() - entry["at"] < ttl:
                continue
            if entry["refreshing"]:
                continue
            entry["refreshing"] = True
        _aggregate_refresh(key, producer, ttl)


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

    def retention_run(self):
        """Manual cleanup: auth under the lock, retention outside it."""
        self.body_json()  # consume the request body
        with _db_lock:
            c = connect()
            try:
                user = self.require_user(c, admin=True)
                if not user:
                    return
                username = user["username"]
            finally:
                c.close()
        deleted = run_retention()
        with _db_lock:
            c = connect()
            try:
                audit(c, username, "retention_run", f"deleted={deleted}")
                c.commit()
            finally:
                c.close()
        return self.send_json(200, {"deleted": deleted})

    def _record_report_run(self, username, template, params, fmt, event_count):
        with _db_lock:
            c = connect()
            try:
                c.execute("INSERT INTO report_runs(definition_id,template,params,format,"
                          "status,event_count,created_by,created_at) "
                          "VALUES(NULL,?,?,?,?,?,?,?)",
                          (template, json.dumps(params), fmt, "generated",
                           event_count, username, now_ts()))
                audit(c, username,
                      "report_generated" if fmt == "preview" else "report_exported",
                      template if fmt == "preview" else f"{template}.{fmt}")
                c.commit()
            finally:
                c.close()

    def report_preview(self):
        """Build the report on a read-only snapshot, outside _db_lock.

        Report aggregations over a large database can take a while; holding
        the global lock for them starved ingest and every other page.
        """
        d = self.body_json()
        c = connect_readonly(timeout=5)
        try:
            user = self.require_user(c)
            if not user:
                return
            username = user["username"]
        finally:
            c.close()
        report = cached_report(d)
        if report.get("refreshing") and not report.get("_cache", {}).get("generated_at"):
            return self.send_json(202, report)
        self._record_report_run(username, report["template"], d, "preview",
                                report["event_count"])
        return self.send_json(200, report)

    def report_export(self, params):
        fmt = params.get("format", "pdf")
        c = connect_readonly(timeout=5)
        try:
            user = self.require_user(c)
            if not user:
                return
            if fmt not in ("pdf", "csv"):
                return self.send_json(400, {"error": "Report export format must be pdf or csv"})
            username = user["username"]
            report = _aggregate_peek(_report_cache_key(params), 60)
            if report is None:
                report = build_report(c, params)
                _aggregate_store(_report_cache_key(params), report)
        finally:
            c.close()
        self._record_report_run(username, report["template"], params, fmt,
                                report["event_count"])
        stamp = datetime.fromtimestamp(now_ts(), timezone.utc).strftime("%Y%m%d-%H%M")
        filename = f"moslog-{report['template']}-{stamp}.{fmt}"
        if fmt == "csv":
            return self.send_bytes(200, report_csv(report), "text/csv",
                                   {"Content-Disposition": f"attachment; filename={filename}"})
        return self.send_bytes(200, report_pdf(report), "application/pdf",
                               {"Content-Disposition": f"attachment; filename={filename}"})

    def events_export(self, params):
        c = connect_readonly(timeout=5)
        try:
            user = self.require_user(c)
            if not user:
                return
            username = user["username"]
            total, events = search_events(
                c, q=params.get("q", ""), minutes=int(params.get("minutes", 60)),
                category=params.get("category", "All"), limit=200, offset=0)
        finally:
            c.close()
        with _db_lock:
            c = connect()
            try:
                audit(c, username, "export", params.get("format", "json"))
                c.commit()
            finally:
                c.close()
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

    def route(self):
        parsed = urlparse(self.path)
        path, params = parsed.path, {k: v[0] for k, v in parse_qs(parsed.query).items()}
        try:
            # Fast paths that must never queue behind _db_lock (retention /
            # writer batches): health, icon, and the read-only GET pages.
            if self.command == "GET" and path == "/healthz":
                return self.send_json(200, health_payload())
            if self.command == "GET" and path == "/icon.png":
                return self.dispatch(None, path, params)
            if self.command == "GET" and path in ("/", "/index.html", "/login", "/setup"):
                c = connect_readonly()
                try:
                    return self.dispatch(c, path, params)
                finally:
                    c.close()
            if self.command == "POST" and path == "/api/retention/run":
                return self.retention_run()
            if self.command == "POST" and path == "/api/reports/preview":
                return self.report_preview()
            if self.command == "GET" and path == "/api/reports/export":
                return self.report_export(params)
            if self.command == "GET" and path == "/api/export":
                return self.events_export(params)
            if self.command == "GET" and path.startswith("/api/"):
                # Read-only API GETs (search, stats, dashboard, lists) run on
                # a WAL snapshot without _db_lock, so a slow aggregation
                # cannot starve ingest or the rest of the UI. Writes still
                # take the lock below.
                c = connect_readonly(timeout=5)
                try:
                    return self.dispatch(c, path, params)
                finally:
                    c.close()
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
            return self.send_json(200, health_payload())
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
            return self.send_json(200, cached_stats())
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
            return self.send_json(200, cached_streams())
        if path == "/api/dashboard":
            return self.send_json(200, cached_dashboard(params.get("minutes", 1440)))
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
        if path == "/api/reports/templates":
            return self.send_json(200, {"templates": REPORT_TEMPLATES,
                                        "presets": list(REPORT_PRESETS),
                                        "email_enabled": get_setting(c, "report_email_enabled") == "true"})
        if path == "/api/reports/definitions":
            if self.command == "POST":
                d = self.body_json()
                schedule = str(d.get("schedule", "none"))
                if schedule not in ("none", "daily", "weekly"):
                    schedule = "none"
                if schedule != "none" and not can_manage_schedule(user):
                    return self.send_json(403, {"error": "Admin role required to schedule reports"})
                template = str(d.get("template", "summary"))
                if template not in {t["id"] for t in REPORT_TEMPLATES}:
                    template = "summary"
                cur = c.execute(
                    "INSERT INTO report_definitions(name,template,params,schedule,enabled,"
                    "created_by,created_at,next_run_at) VALUES(?,?,?,?,1,?,?,?)",
                    (str(d.get("name", "Report"))[:120], template,
                     json.dumps(d.get("params", {})), schedule, user["username"], now_ts(),
                     next_report_run(schedule)))
                audit(c, user["username"], "report_definition_saved", d.get("name", ""))
                return self.send_json(201, {"id": cur.lastrowid})
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM report_definitions ORDER BY created_at DESC LIMIT 100")]
            for r in rows:
                r["params"] = json.loads(r["params"] or "{}")
            return self.send_json(200, {"definitions": rows})
        m = re.match(r"^/api/reports/definitions/(\d+)$", path)
        if m and self.command in ("PUT", "DELETE"):
            row = c.execute("SELECT * FROM report_definitions WHERE id=?",
                            (int(m.group(1)),)).fetchone()
            if not row:
                return self.send_json(404, {"error": "Report definition not found"})
            if row["created_by"] != user["username"] and user["role"] != "admin":
                return self.send_json(403, {"error": "Only the owner or an admin can change this report"})
            if self.command == "DELETE":
                c.execute("DELETE FROM report_definitions WHERE id=?", (int(m.group(1)),))
                audit(c, user["username"], "report_definition_deleted", row["name"])
                return self.send_json(200, {"ok": True})
            d = self.body_json()
            schedule = str(d.get("schedule", row["schedule"]))
            if schedule not in ("none", "daily", "weekly"):
                schedule = "none"
            if schedule != row["schedule"] and not can_manage_schedule(user):
                return self.send_json(403, {"error": "Admin role required to schedule reports"})
            c.execute("UPDATE report_definitions SET name=?, schedule=?, enabled=?, next_run_at=? "
                      "WHERE id=?",
                      (str(d.get("name", row["name"]))[:120], schedule,
                       1 if d.get("enabled", row["enabled"]) else 0,
                       next_report_run(schedule) if schedule != "none" else 0,
                       int(m.group(1))))
            audit(c, user["username"], "report_definition_updated", row["name"])
            return self.send_json(200, {"ok": True})
        if path == "/api/reports/runs":
            rows = [dict(r) for r in c.execute(
                "SELECT id,definition_id,template,format,status,event_count,created_by,created_at "
                "FROM report_runs ORDER BY created_at DESC LIMIT 100")]
            return self.send_json(200, {"runs": rows})
        return self.send_json(404, {"error": "Not found"})

    def stats(self, c):
        return compute_stats(c)

def main():
    init_db()
    threading.Thread(target=writer_thread, daemon=True).start()
    threading.Thread(target=ingest_server, daemon=True).start()
    threading.Thread(target=retention_thread, daemon=True).start()
    threading.Thread(target=report_scheduler_thread, daemon=True).start()
    threading.Thread(target=prewarm_aggregates, daemon=True).start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"MosLog {VERSION} listening on {HOST}:{PORT}, ingest {INGEST_HOST}:{INGEST_PORT}",
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
