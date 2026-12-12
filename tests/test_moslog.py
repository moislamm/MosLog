import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["MOSLOG_DATA"] = tempfile.mkdtemp(prefix="moslog-test-")
import app  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_rfc3164_ssh(self):
        ev = app.parse_syslog_line(
            "<38>Dec 10 00:53:41 ubuntu-server sshd[1842]: Failed password for invalid user admin "
            "from 198.51.100.18 port 51244 ssh2", "192.168.1.23", "imtcp")
        self.assertEqual(ev["host"], "ubuntu-server")
        self.assertEqual(ev["program"], "sshd")
        self.assertEqual(ev["severity"], 6)  # 38 = auth.info; parser keeps PRI severity
        self.assertEqual(ev["category"], "Auth")
        self.assertEqual(ev["fields"]["user"], "admin")
        self.assertEqual(ev["fields"]["src_ip"], "198.51.100.18")

    def test_rfc5424(self):
        ev = app.parse_syslog_line(
            "<134>1 2026-12-10T00:54:18Z fw-01 filterlog 123 ID1 - Blocked inbound TCP "
            "src=192.0.2.44 dst=10.0.0.23 dport=22 action=block")
        self.assertEqual(ev["host"], "fw-01")
        self.assertEqual(ev["program"], "filterlog")
        self.assertEqual(ev["category"], "Firewall")
        self.assertEqual(ev["fields"]["src_ip"], "192.0.2.44")
        self.assertEqual(ev["fields"]["dst_port"], "22")

    def test_json_and_docker(self):
        ev = app.normalise_event({"host": "srv", "program": "docker", "severity": "error",
                                  "message": "Container web restarted"})
        self.assertEqual(ev["severity"], 3)
        self.assertEqual(ev["category"], "Servers")

    def test_cisco(self):
        ev = app.parse_syslog_line(
            "Dec 10 00:52:07 switch-core %STP-4-TOPOLOGY_CHANGE: Topology change on VLAN 20")
        self.assertEqual(ev["category"], "Network")
        self.assertEqual(ev["fields"]["mnemonic"], "TOPOLOGY_CHANGE")


class StoreQueryAlertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()

    def test_store_search_alert_retention_export_shape(self):
        events = []
        for i in range(12):
            ev = app.parse_syslog_line(
                f"<36>Dec 10 01:00:{i:02d} ubuntu-server sshd[9]: Failed password for admin "
                f"from 198.51.100.18 port 510{i:02d} ssh2", "192.168.1.23", "imudp")
            ev["ts"] = time.time()
            events.append(ev)
        with app.connect() as c:
            ids, new_sources = app.store_events(c, events)
            self.assertEqual(len(ids), 12)
            app.evaluate_alerts(c, new_sources)
            total, rows = app.search_events(c, q='severity:<=4 host:ubuntu-server "failed password"',
                                            minutes=60, category="Auth")
            self.assertEqual(total, 12)
            self.assertEqual(rows[0]["fields"]["user"], "admin")
            alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE rule_name LIKE '%SSH%'").fetchone()[0]
            self.assertGreaterEqual(alerts, 1)
            # Retention: age one event beyond the window and clean it.
            c.execute("UPDATE events SET ts=? WHERE id=?", (time.time() - 40 * 86400, ids[0]))
            app.set_setting(c, "retention_days", "30")
            c.commit()
            deleted = app.run_retention(pause_seconds=0)
            self.assertGreaterEqual(deleted, 1)
            total2, _ = app.search_events(c, q="host:ubuntu-server", minutes=0)
            self.assertEqual(total2, 11)

    def test_query_parser(self):
        where, args, terms = app.parse_query('severity:<=3 stream:Firewall ip:192.0.2.44 scan')
        self.assertIn("events.severity <= ?", where)
        self.assertIn("events.category LIKE ?", where)
        self.assertEqual(terms, ["scan"])

    def test_auth_hash(self):
        stored = app.hash_password("correct horse battery")
        self.assertTrue(app.check_password("correct horse battery", stored))
        self.assertFalse(app.check_password("wrong", stored))

    def test_allowlist(self):
        with app.connect() as c:
            app.set_setting(c, "sender_allowlist", "192.168.0.0/16")
            self.assertTrue(app.sender_allowed(c, "192.168.1.23"))
            self.assertFalse(app.sender_allowed(c, "8.8.8.8"))


if __name__ == "__main__":
    unittest.main()


class RetentionAvailabilityTests(unittest.TestCase):
    """Regression tests for the v1.1.0 retention lock-up (UI hanging)."""

    @classmethod
    def setUpClass(cls):
        app.init_db()

    def tearDown(self):
        with app.connect() as c:
            app.set_setting(c, "retention_days", "30")
            app.set_setting(c, "max_storage_mb", "2048")
            ids = [r[0] for r in c.execute(
                "SELECT id FROM events WHERE host LIKE 'retention-%'")]
            app._delete_events(c, ids)

    def _insert(self, host, count, ts, message="retention test event"):
        events = []
        for _ in range(count):
            ev = app.normalise_event({"host": host, "program": "test",
                                      "severity": 6, "category": "Servers",
                                      "message": message})
            ev["ts"] = ts
            ev["received_at"] = ts
            events.append(ev)
        with app.connect() as c:
            ids, _ = app.store_events(c, events)
        return ids

    def test_effective_size_ignores_freelist_and_retention_stops(self):
        ids = self._insert("retention-size", 300, time.time(), "x" * 4000)
        with app.connect() as c:
            app._delete_events(c, ids[:290])
            c.commit()
            c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            effective = app.db_effective_size_mb(c)
            allocated = app.db_size_mb()
            cap = max(1, int(effective) + 1)
            app.set_setting(c, "retention_days", "3650")
            app.set_setting(c, "max_storage_mb", str(cap))
        # Allocated file still exceeds the cap (freelist pages), but the
        # effective size does not, so retention must delete nothing.
        self.assertGreater(allocated, cap)
        self.assertLessEqual(effective, cap)
        self.assertEqual(app.run_retention(pause_seconds=0), 0)

    def test_retention_batches_caps_and_releases_lock(self):
        self._insert("retention-batch", 25, time.time() - 40 * 86400)
        with app.connect() as c:
            app.set_setting(c, "retention_days", "30")
            app.set_setting(c, "max_storage_mb", "2048")
        batches, lock_free = [], []

        def on_batch(deleted_so_far):
            batches.append(deleted_so_far)
            got = []

            def probe():
                acquired = app._db_lock.acquire(timeout=2)
                got.append(acquired)
                if acquired:
                    app._db_lock.release()
            t = threading.Thread(target=probe)
            t.start()
            t.join(3)
            lock_free.append(bool(got and got[0]))

        deleted = app.run_retention(batch_size=10, max_delete=20,
                                    pause_seconds=0, on_batch=on_batch)
        self.assertEqual(deleted, 20)          # per-run cap respected
        self.assertEqual(batches, [10])        # bounded batches, not one sweep
        self.assertEqual(lock_free, [True])    # lock released between batches
        with app.connect() as c:
            remaining = c.execute("SELECT COUNT(*) FROM events "
                                  "WHERE host='retention-batch'").fetchone()[0]
        self.assertEqual(remaining, 5)
        self.assertEqual(app.run_retention(batch_size=10, pause_seconds=0), 5)

    def test_healthz_and_login_respond_while_db_lock_held(self):
        app._health_at = 0.0  # force a fresh count through the read-only path
        results = {}

        def call(path, command="GET"):
            handler = app.Handler.__new__(app.Handler)
            handler.path = path
            handler.command = command
            handler.headers = {}
            handler.send_json = lambda code, obj, headers=None: results.update(
                {path: (code, obj)})
            handler.send_bytes = lambda code, data, ctype="application/json", \
                headers=None: results.update({path: (code, data)})
            handler.route()

        app._db_lock.acquire()
        try:
            for path, command in (("/healthz", "GET"), ("/login", "GET"),
                                  ("/api/events", "GET"),
                                  ("/api/reports/preview", "POST")):
                t = threading.Thread(target=call, args=(path, command))
                t.start()
                t.join(5)
                self.assertFalse(t.is_alive(), f"{path} blocked behind _db_lock")
        finally:
            app._db_lock.release()
        # Unauthenticated read/report routes answer 401 from the read-only
        # path instead of queueing behind the lock.
        self.assertEqual(results["/api/events"][0], 401)
        self.assertEqual(results["/api/reports/preview"][0], 401)
        code, payload = results["/healthz"]
        self.assertEqual(code, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["version"], app.VERSION)
        self.assertIn("events", payload)
        self.assertIn(results["/login"][0], (200, 302))

    def test_report_host_filter_is_exact_and_index_friendly(self):
        with app.connect() as c:
            _join, clause, args = app.report_where(
                c, {"host": "fw-01", "program": "filterlog"}, 0, 9999999999)
        self.assertIn("events.host=?", clause)
        self.assertIn("events.program=?", clause)
        self.assertIn("fw-01", args)
        self.assertNotIn("%fw-01%", args)


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        now = time.time()
        samples = [
            ("fw-01", "filterlog", 4, "Firewall",
             "Blocked inbound TCP src=192.0.2.44 dst=10.0.0.23 dport=22 action=block"),
            ("fw-01", "filterlog", 4, "Firewall",
             "Blocked inbound TCP src=192.0.2.44 dst=10.0.0.23 dport=443 action=block"),
            ("srv-01", "sshd", 4, "Auth",
             "Failed password for admin from 198.51.100.18 port 51244 ssh2"),
            ("srv-01", "sshd", 4, "Auth",
             "Failed password for root from 198.51.100.18 port 51245 ssh2"),
            ("srv-01", "docker", 3, "Servers", "Container web restarted with error"),
            ("srv-02", "kernel", 6, "Servers", "Routine status ok"),
        ]
        events = []
        for i, (host, prog, sev, cat, msg) in enumerate(samples):
            ev = app.normalise_event({"host": host, "program": prog, "severity": sev,
                                      "category": cat, "message": msg})
            ev["ts"] = now - 3600 + i * 60
            ev["received_at"] = ev["ts"]
            events.append(ev)
        with app.connect() as c:
            c.execute("DELETE FROM events WHERE host IN ('fw-01','srv-01','srv-02')")
            app.store_events(c, events)
            c.execute("INSERT INTO alerts(rule_id,rule_name,severity,title,detail,event_count,"
                      "status,created_at) VALUES(1,'Repeated SSH failures','warning',"
                      "'SSH failures burst','',2,'open',?)", (now - 1800,))

    def test_templates_distinct_and_aggregated(self):
        titles = {}
        with app.connect() as c:
            for t in ("summary", "top", "severity", "alerts", "auth", "firewall"):
                rep = app.build_report(c, {"template": t, "preset": "24h"})
                titles[t] = [s["title"] for s in rep["sections"]]
                self.assertTrue(rep["cards"])
                self.assertTrue(rep["sections"])
            auth = app.build_report(c, {"template": "auth", "preset": "24h"})
            self.assertEqual(auth["event_count"], 2)
            fw = app.build_report(c, {"template": "firewall", "preset": "24h"})
            self.assertEqual(fw["event_count"], 2)
            top = app.build_report(c, {"template": "top", "preset": "24h"})
            hosts = {r["label"]: r["count"] for s in top["sections"]
                      if s["title"] == "Top sources (hosts)" for r in s["rows"]}
            self.assertEqual(hosts.get("srv-01"), 3)
        # Distinct section sets, not one report retitled.
        self.assertNotEqual(titles["auth"], titles["firewall"])
        self.assertNotEqual(titles["summary"], titles["severity"])
        self.assertIn("Alerts by rule", titles["alerts"])

    def test_report_filters_and_empty(self):
        with app.connect() as c:
            rep = app.build_report(c, {"template": "summary", "preset": "24h",
                                       "host": "fw-01", "max_severity": 4})
            self.assertEqual(rep["event_count"], 2)
            rep = app.build_report(c, {"template": "summary", "preset": "24h",
                                       "q": "program:sshd \"failed password\""})
            self.assertEqual(rep["event_count"], 2)
            past = time.time() - 90 * 86400
            rep = app.build_report(c, {"template": "summary",
                                       "from": app.iso(past), "to": app.iso(past + 3600)})
            self.assertEqual(rep["event_count"], 0)
            self.assertTrue(any("No events matched" in n for n in rep["notices"]))

    def test_report_csv_and_pdf(self):
        with app.connect() as c:
            rep = app.build_report(c, {"template": "auth", "preset": "24h"})
        text = app.report_csv(rep)
        self.assertIn("Authentication failures", text)
        self.assertIn("Failures by user", text)
        self.assertIn("admin", text)
        pdf = app.report_pdf(rep)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Type /Page", pdf)
        self.assertIn(b"/Subtype /Image", pdf)  # mo-icon embedded
        import zlib
        streams = []
        for part in pdf.split(b"stream\n")[1:]:
            try:
                streams.append(zlib.decompress(part.split(b"\nendstream")[0]))
            except Exception:
                pass
        joined = b"\n".join(streams)
        self.assertIn(b"Authentication failures", joined)
        self.assertIn(b"page 1 of", joined)

    def test_schedule_permission_and_due_run(self):
        self.assertFalse(app.can_manage_schedule({"role": "viewer"}))
        self.assertTrue(app.can_manage_schedule({"role": "admin"}))
        with app.connect() as c:
            cur = c.execute(
                "INSERT INTO report_definitions(name,template,params,schedule,enabled,"
                "created_by,created_at,next_run_at) VALUES('Daily summary','summary',"
                "'{\"preset\":\"24h\"}','daily',1,'admin',?,?)",
                (time.time(), time.time() - 60))
            ran = app.run_due_reports(c)
            self.assertGreaterEqual(ran, 1)
            row = c.execute("SELECT next_run_at FROM report_definitions WHERE id=?",
                            (cur.lastrowid,)).fetchone()
            self.assertGreater(row[0], time.time())
            runs = c.execute("SELECT COUNT(*) FROM report_runs WHERE definition_id=?",
                             (cur.lastrowid,)).fetchone()[0]
            self.assertEqual(runs, 1)


class AggregateCacheTests(unittest.TestCase):
    """Regression tests for v1.1.2 initial-page performance fix."""

    @classmethod
    def setUpClass(cls):
        app.init_db()

    def setUp(self):
        with app._aggregate_lock:
            app._aggregate_cache.clear()

    def _wait_value(self, key, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with app._aggregate_lock:
                entry = app._aggregate_cache.get(key, {})
                if entry.get("value") is not None and not entry.get("refreshing"):
                    return entry["value"]
            time.sleep(0.02)
        self.fail(f"aggregate {key} never refreshed")

    def test_placeholder_served_immediately_and_no_stampede(self):
        calls = []
        gate = threading.Event()

        def producer():
            calls.append(1)
            gate.wait(5)
            return {"n": 42}

        start = time.time()
        results = [app._aggregate_get("t1", 30, producer, {"n": 0})
                   for _ in range(5)]
        self.assertLess(time.time() - start, 1)       # never blocks on scan
        self.assertTrue(all(r["n"] == 0 for r in results))
        self.assertTrue(all(r["_cache"]["refreshing"] for r in results))
        self.assertTrue(all(not r["_cache"]["generated_at"] for r in results))
        gate.set()
        self.assertEqual(self._wait_value("t1"), {"n": 42})
        self.assertEqual(len(calls), 1)                # stampede protection
        fresh = app._aggregate_get("t1", 30, producer, {"n": 0})
        self.assertEqual(fresh["n"], 42)
        self.assertFalse(fresh["_cache"]["stale"])

    def test_stale_served_while_refresh_runs(self):
        app._aggregate_store("t2", {"n": 1})
        with app._aggregate_lock:
            app._aggregate_cache["t2"]["at"] = time.time() - 3600
        gate = threading.Event()

        def producer():
            gate.wait(5)
            return {"n": 2}

        start = time.time()
        stale = app._aggregate_get("t2", 30, producer, {"n": 0})
        self.assertLess(time.time() - start, 1)
        self.assertEqual(stale["n"], 1)                # stale, not placeholder
        self.assertTrue(stale["_cache"]["stale"])
        self.assertTrue(stale["_cache"]["refreshing"])
        gate.set()
        self.assertEqual(self._wait_value("t2"), {"n": 2})

    def test_cached_stats_dashboard_report_correctness(self):
        now = time.time()
        ev = app.normalise_event({"host": "cache-test-host", "program": "filterlog",
                                  "severity": 4, "category": "Firewall",
                                  "message": "Blocked cache test action=block"})
        ev["ts"] = now
        ev["received_at"] = now
        with app.connect() as c:
            ids, _ = app.store_events(c, [ev])
            direct = app.compute_stats(c)
        try:
            first = app.cached_stats()
            self.assertIn("_cache", first)
            self._wait_value("stats")
            warm = app.cached_stats()
            self.assertGreaterEqual(warm["today"], 1)
            self.assertEqual(len(warm["volume"]), 24)
            self.assertGreaterEqual(direct["today"], 1)
            app.cached_dashboard(1440)
            dash = self._wait_value("dashboard:1440")
            self.assertIn("top_sources", dash)
            report = app.cached_report({"template": "summary", "preset": "1h",
                                        "host": "cache-test-host"})
            key = app._report_cache_key({"template": "summary", "preset": "1h",
                                         "host": "cache-test-host"})
            ready = self._wait_value(key)
            self.assertGreaterEqual(ready["event_count"], 1)
            warm_report = app.cached_report({"template": "summary", "preset": "1h",
                                             "host": "cache-test-host"})
            self.assertFalse(warm_report.get("refreshing"))
            self.assertGreaterEqual(warm_report["event_count"], 1)
        finally:
            with app.connect() as c:
                app._delete_events(c, ids)

    def test_ui_does_not_block_shell_or_events_on_stats(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "index.html")) as fh:
            html = fh.read()
        self.assertNotIn("Promise.all([api('/api/stats')", html)
        self.assertNotIn("await chrome()", html)
        self.assertIn("loadEvents();loadStats();loadSaved()", html)
        self.assertIn("Loading events", html)
        self.assertIn("AbortController", html)


class IndexProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()

    def test_probe_stats_dashboard_and_fast_summary(self):
        now = time.time()
        samples = [("probe-fw", "filterlog", 4, "Firewall"),
                   ("probe-fw", "filterlog", 3, "Firewall"),
                   ("probe-srv", "sshd", 6, "Auth")]
        events = []
        for host, prog, sev, cat in samples:
            ev = app.normalise_event({"host": host, "program": prog,
                                      "severity": sev, "category": cat,
                                      "message": f"probe event {host} {sev}"})
            ev["ts"] = now
            ev["received_at"] = now
            events.append(ev)
        with app.connect() as c:
            ids, _ = app.store_events(c, events)
        try:
            with app.connect() as c:
                stats = app.compute_stats(c)
                dash = app.compute_dashboard(c, 1440)
                report = app.build_report(c, {"template": "summary",
                                              "preset": "1h"})
                total = c.execute("SELECT COUNT(*) FROM events WHERE ts>=?",
                                  (now - 3600,)).fetchone()[0]
            self.assertGreaterEqual(stats["today"], 3)
            self.assertEqual(len(stats["volume"]), 24)
            self.assertGreaterEqual(stats["volume"][-1]["count"], 3)
            self.assertTrue(any(r["host"] == "probe-fw" and r["count"] >= 2
                                for r in dash["top_sources"]))
            self.assertTrue(any(r["program"] == "filterlog"
                                for r in dash["top_programs"]))
            self.assertEqual(report["event_count"], total)
            cards = {card["label"]: card["value"] for card in report["cards"]}
            self.assertEqual(cards["Events in period"], total)
            self.assertGreaterEqual(cards["Errors (error and above)"], 1)
            titles = [sec["title"] for sec in report["sections"]]
            self.assertIn("Volume trend", titles)
            self.assertIn("Notable events", titles)
        finally:
            with app.connect() as c:
                app._delete_events(c, ids)
                c.execute("DELETE FROM seen_sources WHERE source LIKE 'probe-%'")
