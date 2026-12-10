# Changelog

## 1.0.0 — 2026-12-10

Initial public release of MosLog, a standalone lightweight rsyslog GUI
with Graylog/SIEM-lite features.

- Real rsyslog UDP/TCP collector with disk-assisted forwarding queue
- SQLite WAL + FTS5 local index and batch ingestion
- Search with field-filter query syntax, streams, live tail and dashboards
- Parsers for generic syslog, JSON/GELF-style, SSH/auth, firewall/filterlog,
  DHCP, Docker, switch/Cisco-style and key=value messages
- Alert rules, saved searches, CSV/JSON export and retention controls
- First-run admin creation, admin/viewer roles, audit log, sender
  allowlist, rate limits and message-size controls
- Daylight, Midnight Teal and Graphite Violet themes
- Docker Compose deployment with persistent data and spool volumes

Known limits: TLS syslog is not configured in v1; SQLite targets homelab
and small-network volumes rather than multi-node search clusters.
