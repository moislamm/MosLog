# MosLog

**MosLog is a standalone, lightweight rsyslog GUI with Graylog/SIEM-lite
features for homelabs and small networks.**

It receives syslog, parses and indexes it locally, and gives you fast
search, streams, dashboards, alert rules, reports, retention controls
and export —
without running a Graylog/OpenSearch/Elasticsearch cluster.

MosLog is a standalone application. It has **no MosNIC integration or
dependency**; it only shares the MosSuite visual identity (slate surfaces,
teal accent, Daylight / Midnight Teal / Graphite Violet themes and a
matching login card).

![MosLog icon](icon.png)

## Screenshots

Dark mode (Midnight Teal), shown with demo data.

**Log search** — query syntax, stream filters, ingest stats, event-volume
chart, event list and parsed event detail.

![MosLog log search in dark mode with demo data](docs/screenshots/search-dark.png)

**Alerts** — open alerts and configurable alert rules.

![MosLog alerts and alert rules in dark mode with demo data](docs/screenshots/alerts-dark.png)

**Dashboards** — top sources and programs, severities and streams.

![MosLog dashboards in dark mode with demo data](docs/screenshots/dashboards-dark.png)

**Parsers** — built-in parsers and the fields each one extracts.

![MosLog parsers in dark mode](docs/screenshots/parsers-dark.png)

## Features

- Real **rsyslog** collector receiving syslog over **UDP and TCP**
- HTTP JSON ingest with an admin-managed token
- Fast local search backed by **SQLite WAL + FTS5**
- Query syntax with free text and field filters
- Streams/categories for Firewall, Auth, Network, Servers and more
- Live tail, event-volume chart, top sources and dashboards
- Event detail with parsed fields and the original raw message
- Parsers for RFC 3164, RFC 5424, JSON/GELF-style messages, SSH/auth,
  firewall/filterlog, DHCP, Docker, switch/Cisco-style and `key=value` logs
- Alert rules for repeated SSH failures, error bursts, firewall-block
  bursts and new sources
- Saved searches and CSV/JSON event export
- **Reports** (1.1.0): daily/period summary, top sources & programs,
  severity trend, alert summary, authentication failures and
  firewall/block activity templates with period presets/custom range,
  stream/host/program/severity/query filters, on-screen preview, PDF and
  CSV download, saved definitions, run history and optional daily/weekly
  in-app scheduled generation (admin-only; email delivery off by default)
- Retention by age and storage cap
- First-run administrator creation — **no default credentials**
- Admin/viewer roles, audit log, sender allowlist, per-sender rate limits
  and maximum message-size controls
- Small Docker footprint, suitable for a home server or small VM

## Architecture

MosLog runs as two containers:

- **`moslog-rsyslog`** — rsyslog collector. It uses host networking so the
  real sender IP is preserved instead of Docker's bridge gateway. It
  receives syslog on **5514/udp + 5514/tcp**, wraps each message as JSON
  and forwards it to the app's loopback-only ingest port through a
  disk-assisted queue.
- **`moslog-app`** — Python UI/API on host port **8090**. It stores events
  in a SQLite WAL + FTS5 index in the `moslog-data` Docker volume and
  provides batch ingestion, parsing, search, streams, dashboards, alerts,
  reports, retention, export, roles and audit logging.

No external search cluster or cloud service is required. Log data stays on
your own host.

## Quickstart

Requirements: Docker and Docker Compose (the legacy `docker-compose`
1.29.2 is also supported; no BuildKit-only features are used).

```bash
git clone https://github.com/moislamm/MosLog.git
cd MosLog
docker compose up -d --build
docker compose ps
curl http://127.0.0.1:8090/healthz
```

If your host only has the legacy binary, use `docker-compose` instead of
`docker compose`.

Then open:

```text
http://<moslog-host>:8090/
```

Create the first administrator account. There are no default credentials.

> **Port note:** the rsyslog container uses host networking and binds
> 5514/udp and 5514/tcp directly on the Docker host. Make sure those ports
> are free and that your firewall allows syslog only from trusted senders.

## Send logs to MosLog

Replace `moslog.example.com` with the hostname or IP address of your
MosLog host.

### rsyslog sender

```text
*.* action(type="omfwd" target="moslog.example.com" port="5514" protocol="tcp")
```

Traditional syntax:

```text
*.* @@moslog.example.com:5514
```

for TCP, or:

```text
*.* @moslog.example.com:5514
```

for UDP.

### OPNsense / pfSense

Enable remote syslog and point it at your MosLog host, port **5514**, using
UDP or TCP.

### HTTP JSON ingest

The ingest token is shown to administrators on the Inputs page and can be
rotated there.

```bash
curl -X POST http://<moslog-host>:8090/api/ingest \
  -H 'X-Ingest-Token: <token>' \
  -H 'Content-Type: application/json' \
  -d '{"host":"server-01","program":"app","severity":"error","message":"disk full"}'
```

## Query syntax

Search supports free text plus field filters:

```text
severity:<=4 host:fw-01 stream:Firewall "failed password"
program:sshd ip:198.51.100.18
```

Supported fields include:

`severity`, `host`/`source`, `program`/`app`, `stream`/`category`,
`facility`, `transport`, `source_ip`, `ip`, `src_ip`, `dst_ip`, `user`,
`action`, `port` and `dst_port`.

## Security

- Authenticated UI with first-run admin creation
- PBKDF2 password hashing, HttpOnly session cookies and CSRF checks
- Admin/viewer roles and an audit log
- Sender allowlist (private ranges by default), per-sender rate limiting
  and maximum message size, configurable in Settings
- The internal rsyslog-to-app ingest port is published on loopback only
- **TLS syslog on 6514 is not configured in v1**, and the Inputs page says
  so. Use a trusted LAN/VPN, or terminate TLS in front of MosLog, for
  untrusted paths.
- Put the UI behind HTTPS/a reverse proxy before exposing it beyond a
  trusted LAN. Do not expose the syslog ports to the public internet.

## Data, backup, restore and upgrade

Docker volumes:

- `moslog-data` — SQLite database at `/data/moslog.db`
- `moslog-spool` — rsyslog disk-assisted forwarding queue

Example backup (stop the app first for a perfectly consistent copy, or use
SQLite's `.backup` command):

```bash
docker run --rm \
  -v moslog-data:/data \
  -v "$PWD":/backup \
  alpine tar czf /backup/moslog-data.tgz -C /data .
```

To restore, extract the tarball back into the `moslog-data` volume and run
`docker compose up -d`.

To upgrade, pull or replace the source and run:

```bash
docker compose up -d --build
```

The database schema is created/upgraded idempotently at startup.

Legacy `docker-compose` 1.29.2 can occasionally fail while recreating a
container with `KeyError: 'ContainerConfig'`. If that happens, remove only
the stale renamed MosLog container and run `docker-compose up -d` again;
the named volumes are preserved.

## Honest limits

- SQLite is excellent for homelab and small-network log volumes; MosLog is
  not a multi-node search cluster. Retention by days and storage cap keeps
  the index bounded. The storage cap is measured on effective (used-page)
  size, and cleanup runs in small committed batches that release the
  database lock between batches, so retention cannot starve the UI or
  ingest. Note the database file itself does not shrink when events are
  deleted (pages go to SQLite's freelist for reuse); reclaiming disk needs
  an offline VACUUM with enough free space.
- Alert notifications are recorded in-app. External notification channels
  are off/not configured by default.
- TLS syslog is not included in v1.
- Parser coverage is intentionally practical rather than exhaustive. Raw
  messages are always preserved, even when no specific parser matches.

## Development

Run the tests from a checkout:

```bash
python3 -m unittest discover -s tests -v
```

## Licence

MIT — see [LICENSE](LICENSE).

## Keywords

self-hosted, rsyslog, syslog, log management, log analysis, SIEM,
Graylog alternative, security monitoring, homelab, home server, Docker,
Python, SQLite, FTS5, log search, alerting, network monitoring,
observability, privacy, local-first.

## Performance (1.1.2)

Stats, dashboard, streams and report previews are cached
(stale-while-revalidate, 30–60s TTL, background refresh with stampede
protection and startup pre-warming), so the initial page loads promptly
even with a million stored events. The UI renders events independently
of statistics and shows loading states while aggregates refresh.

