# Log Anomaly & Root Cause Analyzer

Reads Nginx or JSON service logs from a local folder or AWS S3, detects 5xx and
latency spikes over a rolling 5-minute window, and records each incident with a
likely cause and runbook steps.

**Problem it solves:** on-call engineers lose time searching raw logs to learn
what broke, where and since when.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/generate_logs.py --spike both --seed 42
uvicorn app.main:app --no-access-log
```

In a second terminal:

```bash
curl -s -X POST http://127.0.0.1:8000/ingest
curl -s http://127.0.0.1:8000/incidents
curl -s http://127.0.0.1:8000/metrics/summary
```

Interactive API docs: http://127.0.0.1:8000/docs

### Docker

```bash
docker build -t log-analyzer .
docker run --rm -p 8000:8000 \
  -v "$PWD/logs:/data/logs:ro" -v analyzer-data:/data log-analyzer
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Checks the database; returns 503 if unavailable |
| POST | `/ingest` | Processes new log lines |
| GET | `/incidents?limit=&offset=&severity=` | Incidents, newest first; optional `low`, `medium`, `high` or `critical` |
| GET | `/metrics/severity` | Number of incidents at each severity |
| GET | `/metrics/summary?window_minutes=` | Per-endpoint requests, 5xx rate, average and p95 latency |
| GET | `/dashboard` | Opens the monitoring dashboard |
## Dashboard

The project includes a web-based monitoring dashboard built with HTML, CSS and JavaScript.

**Features:**
- Service health monitoring with 10-second auto-refresh
- Request counts and 5xx error rates
- Average and p95 latency metrics
- Automatic anomaly and incident detection
- Root cause analysis and troubleshooting runbooks
- Manual log ingestion through the dashboard

**Access:** `http://127.0.0.1:8000/dashboard`
![Project Dashboard](screenshots/127.0.0.1_8000_dashboard.png)

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./analyzer.db` | Use `postgresql+psycopg://user:pass@host:5432/db` for PostgreSQL |
| `LOG_DIR` | `logs` | Local log folder, also the S3 fallback |
| `LOG_S3_BUCKET` | unset | Read from this bucket when set |
| `LOG_S3_PREFIX` | empty | Key prefix inside the bucket |
| `INGEST_INTERVAL_SECONDS` | `0` | Automatic ingestion period; 0 turns it off |
| `LOG_LEVEL` | `INFO` | Application log level |

S3 access uses the standard AWS credential chain (for example an IAM role). The
role needs only `s3:ListBucket` and `s3:GetObject`.

## Architecture

```mermaid
flowchart LR
    S3[(AWS S3)] --> ING[ingestion.py]
    DIR[(Local folder)] --> ING
    ING --> PAR[parser.py]
    PAR --> EV[(log_events)]
    EV --> COR[correlation.py]
    COR --> DET[detector.py]
    COR --> RCA[rca_engine.py]
    COR --> INC[(incidents)]
    ING --> CP[(file_checkpoints)]
    EV --> API[main.py FastAPI]
    INC --> API
```

### One ingestion run, per file

```mermaid
sequenceDiagram
    participant I as Ingestion
    participant F as Log file
    participant D as Database
    I->>D: read checkpoint (offset, hash)
    I->>F: re-hash bytes before the offset
    alt hash differs or file is shorter
        I->>F: rotated, restart from byte 0
    end
    I->>D: BEGIN
    I->>D: insert events, skip known positions
    I->>D: detect, then insert or extend incidents
    I->>D: save new offset and hash
    I->>D: COMMIT (any failure rolls back everything)
```

## Detection rules

| Rule | Default |
|---|---|
| Window | 5 minutes, per (service, endpoint) |
| Error spike | 5xx rate strictly above 5%, with at least 5 errors |
| Latency spike | p95 above 500 ms |
| Minimum traffic | 50 requests in the window |
| End of an episode | 60 seconds without a breach |

## Severity rules

Severity shows how far past its limit an incident's peak went.

| Severity | 5xx error rate | p95 latency |
|---|---|---|
| low | above 5%, below 7.5% | above 500 ms, below 750 ms |
| medium | 7.5% to below 10% | 750 ms to below 1000 ms |
| high | 10% to below 25% | 1000 ms to below 2000 ms |
| critical | 25% or more | 2000 ms or more |

These are chosen defaults, not an industry standard. Change them with
environment variables, then restart the app:

| Variable | Default |
|---|---|
| `SEVERITY_ERROR_MEDIUM_PCT` | `7.5` |
| `SEVERITY_ERROR_HIGH_PCT` | `10` |
| `SEVERITY_ERROR_CRITICAL_PCT` | `25` |
| `SEVERITY_LATENCY_MEDIUM_MULTIPLE` | `1.5` |
| `SEVERITY_LATENCY_HIGH_MULTIPLE` | `2` |
| `SEVERITY_LATENCY_CRITICAL_MULTIPLE` | `4` |

Latency values are multiples of the 500 ms limit. New rules apply to new
incidents, and to an existing one only if its peak gets worse.

## Email alerts

A new HIGH or CRITICAL incident, or one that rises to that level, sends one
email. LOW and MEDIUM never do. Alerts are off by default.

| Variable | Meaning |
|---|---|
| `ALERTS_ENABLED` | `true` to turn alerts on |
| `SMTP_HOST` | For Gmail: `smtp.gmail.com` |
| `SMTP_PORT` | `587` (STARTTLS) or `465` (SSL) |
| `SMTP_EMAIL` | Sending address and login |
| `SMTP_APP_PASSWORD` | App password, not your normal password |
| `ALERT_RECIPIENT` | Address that receives alerts |

Set them in the terminal that starts the app. A `.env` file is not read.
Send one test email with `python scripts/send_test_email.py`.

- Incidents found while alerts are off are not emailed later.
- Failed sends are retried at later ingestions, up to 5 attempts.
- If the connection drops while sending, or the app stops at that moment, the
  alert is left `unknown` or `sending` and is not resent. Check the inbox.
- The history is in the `incident_alerts` table.

## Design decisions and trade-offs

| Decision | Why | Cost / alternative |
|---|---|---|
| `deque` for the window | O(1) append and expiry | A sorted list is also kept for p95, O(n) per update; t-digest scales better |
| Unique constraints for idempotency | Holds even when two writers race on one row | Needs a dialect-specific `ON CONFLICT` |
| Offset plus prefix hash | Detects rotation and truncation | Re-reads consumed bytes on each run |
| One transaction per file | No half-processed state | A very large file means a long transaction |
| Detect from stored events | Outages split across runs stay one incident | Extra query on each run with new data |
| Fingerprint per 5-minute bucket | Blocks duplicate alerts | A second, separate outage in the same bucket is dropped |
| Rule-based root cause | Predictable and easy to audit | Gives a hypothesis, not proof |
| SQLite by default | No setup | One writer at a time; use PostgreSQL for more |

## SQL reporting

Incidents per day and severity (SQLite):

```sql
SELECT date(window_start) AS day, service, severity, COUNT(*) AS incidents,
       ROUND(AVG((julianday(window_end) - julianday(window_start)) * 1440), 1)
           AS avg_minutes
FROM incidents
GROUP BY day, service, severity
ORDER BY day DESC, incidents DESC;
```

## Testing

```bash
pytest -q
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/scratch pytest -q
```

The second command **drops the tables** in that database, so use a disposable one.

## Known limitations and next steps

- `POST /ingest` has no authentication; add it before exposing the service.
- The ingestion lock is per process. Several instances need a distributed lock.
- S3 objects are downloaded on every run; store ETags to skip unchanged ones.
- Offsets are 32-bit integers on PostgreSQL, so files over 2 GB need `BigInteger`.
- Log streams are told apart by their first record, assumed to be unique.
- An incident is not withdrawn if later data from another file lowers the rate.
- Tables are created at startup; a real deployment would use Alembic migrations.
- Old events are never purged; add a retention job.
- Alerts are email only, and are retried only when ingestion runs.
