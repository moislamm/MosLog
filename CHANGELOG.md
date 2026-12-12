# Changelog

## 1.1.2 — 2026-12-12

Initial-page performance fix for large databases (million-event scale).

- Stats, dashboard, streams and report previews are cached with
  stale-while-revalidate: requests serve fresh/stale values or a loading
  placeholder immediately while a single background refresh recomputes,
  with stampede protection and startup pre-warming
- Stats computation uses fewer scans (exact 24h totals from the volume
  scan; newest-event lookup by id instead of an unindexed MAX), and the
  health-check event count refreshes in the background instead of
  counting in the request
- Stats/dashboard and the unfiltered summary report use index-only
  count probes instead of per-event table lookups
- UI renders the shell and events independently of stats (no duplicate
  `/api/stats` calls, client-side dedupe/cache, request timeouts and
  visible loading states); report preview polls while generating

## 1.1.1 — 2026-12-11

Availability fix for the retention lock-up that could hang the UI.

- Retention storage cap now uses effective (used-page) size — allocated
  pages minus SQLite freelist, plus WAL — instead of raw file size, which
  deletions never shrink, so cleanup converges instead of looping
- Retention (age and storage cap) deletes in bounded batches of 1,000,
  committing and releasing the database lock between batches, pausing
  briefly, with a 100,000-event cap per run; passive WAL checkpointing
  replaces the blocking truncate checkpoint
- `/healthz`, the icon and the read-only login/root/setup pages no longer
  queue behind the global database lock (read-only WAL snapshot), and the
  ingest writer yields between batches
- Read-only API GETs (search, stats, dashboard, lists), report preview and
  report/event export build on a read-only WAL snapshot outside the global
  lock, so a slow aggregation on a large database cannot starve ingest or
  the rest of the UI; report host/program filters are exact matches so the
  host/program indexes apply instead of a substring full scan

## 1.1.0 — 2026-12-10

Basic reporting.

- Reports page with six templates: daily/period summary, top sources &
  programs, severity trend, alert summary, authentication failures and
  firewall/block activity, each with distinct aggregations
- Period presets plus custom range; stream, host, program, severity and
  query-syntax filters
- On-screen preview with summary cards, charts/tables, top lists, alert
  counts and notable events; clean empty-period handling
- PDF (paginated, branded, explicit truncation notes) and CSV export
- Saved report definitions, run history and optional daily/weekly in-app
  scheduled generation (admin-only; email delivery off by default)
- Viewer run/export permissions, admin-only scheduling, audit entries for
  report generation and export; bounded queries and capped lists

## 1.0.0 — 2026-12-10

Initial release: rsyslog UDP/TCP collector, SQLite WAL + FTS5 index,
search, streams, dashboards, alert rules, parsers, retention, CSV/JSON
event export, admin/viewer roles, audit log and MosSuite themes.
