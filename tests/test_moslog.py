import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["MOSLOG_DATA"] = tempfile.mkdtemp(prefix="moslog-test-")
import app  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_rfc3164_ssh(self):
        ev = app.parse_syslog_line(
            "<38>Dec 10 00:53:41 server-01 sshd[1842]: Failed password for invalid user admin "
            "from 198.51.100.18 port 51244 ssh2", "192.0.2.23", "imtcp")
        self.assertEqual(ev["host"], "server-01")
        self.assertEqual(ev["program"], "sshd")
        self.assertEqual(ev["severity"], 6)  # 38 = auth.info; parser keeps PRI severity
        self.assertEqual(ev["category"], "Auth")
        self.assertEqual(ev["fields"]["user"], "admin")
        self.assertEqual(ev["fields"]["src_ip"], "198.51.100.18")

    def test_rfc5424(self):
        ev = app.parse_syslog_line(
            "<134>1 2026-12-10T00:54:18Z fw-01 filterlog 123 ID1 - Blocked inbound TCP "
            "src=192.0.2.44 dst=192.0.2.23 dport=22 action=block")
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
                f"<36>Dec 10 01:00:{i:02d} server-01 sshd[9]: Failed password for admin "
                f"from 198.51.100.18 port 510{i:02d} ssh2", "192.0.2.23", "imudp")
            ev["ts"] = time.time()
            events.append(ev)
        with app.connect() as c:
            ids, new_sources = app.store_events(c, events)
            self.assertEqual(len(ids), 12)
            app.evaluate_alerts(c, new_sources)
            total, rows = app.search_events(c, q='severity:<=4 host:server-01 "failed password"',
                                            minutes=60, category="Auth")
            self.assertEqual(total, 12)
            self.assertEqual(rows[0]["fields"]["user"], "admin")
            alerts = c.execute("SELECT COUNT(*) FROM alerts WHERE rule_name LIKE '%SSH%'").fetchone()[0]
            self.assertGreaterEqual(alerts, 1)
            # Retention: age one event beyond the window and clean it.
            c.execute("UPDATE events SET ts=? WHERE id=?", (time.time() - 40 * 86400, ids[0]))
            app.set_setting(c, "retention_days", "30")
            deleted = app.run_retention(c)
            self.assertGreaterEqual(deleted, 1)
            total2, _ = app.search_events(c, q="host:server-01", minutes=0)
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
