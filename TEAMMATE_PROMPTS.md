# SentinelX — Teammate Prompts
# Copy the relevant section and give it to your LLM

================================================================================
PROMPT FOR MEMBER 2 (Email Threat / Deep Learning)
================================================================================

I am working on a team project called SentinelX — an AI-powered corporate
security intelligence platform. I need to build the Email Threat Detection
module (Member 2).

## Project context
- Backend: Python 3.13 + FastAPI running on port 8000
- Database: PostgreSQL 19, DB name: sentinelx_db, user: sentinelx_user, pass: sentinelx_pass
- Shared backend folder: backend/
- My module folder: backend/modules/email_threat/
- Files I must create: __init__.py, detector.py, router.py

## Shared files already built (DO NOT MODIFY)
- backend/database.py — SQLAlchemy engine + SessionLocal + get_db()
- backend/models.py — all DB table definitions
- backend/schemas.py — shared Pydantic schemas including AlertOut
- backend/main.py — FastAPI app (I must uncomment the email_router line when ready)

## Database tables I must use
All alerts go into the shared `security_alerts` table with module = "email_threat"

security_alerts columns:
  id, employee_id (str), module (str), event_type (str),
  severity (enum: low/medium/high/critical),
  risk_score (float 0-100), timestamp, status (enum: open/under_investigation/resolved),
  details (JSON — put anything extra here)

employees table columns:
  employee_id (PK), name, department, role, dlp_permission

## Employees in the system
  EMP101 - Michael Scott  - Management - Regional Manager
  EMP102 - Dwight Schrute - Sales       - Assistant Manager
  EMP103 - Jim Halpert    - Sales       - Sales Rep
  EMP104 - Ryan Howard    - Temp        - Business Dev
  EMP105 - Angela Martin  - Accounting  - Senior Accountant

## Alert JSON format ALL modules must follow
{
  "employee_id": "EMP104",
  "module": "email_threat",
  "event_type": "phishing_detected",
  "severity": "high",
  "risk_score": 85.0,
  "timestamp": "2025-12-17T10:00:00+00:00",
  "status": "open",
  "details": {}
}

## My router must
- prefix: /email
- POST /email/analyze — accept email content, return alert or clean
- GET  /email/alerts  — return all email_threat alerts
- GET  /email/summary — return counts by severity (same format as DLP summary)
- Use AlertOut from schemas.py for response shapes

## What to register in main.py
Uncomment this line:
  from modules.email_threat.router import router as email_router
  app.include_router(email_router)

## Event types to use
  phishing_detected, suspicious_url, sender_impersonation,
  malicious_attachment, spam

## What Member 1 (DLP) provides for correlation
GET http://localhost:8000/dlp/summary  — total DLP alerts + by severity
GET http://localhost:8000/dlp/alerts   — all DLP alerts with employee_id
Use employee_id to correlate: if same employee has both DLP + email alerts = higher risk

================================================================================
PROMPT FOR MEMBER 3 (Network IDS)
================================================================================

I am working on a team project called SentinelX — an AI-powered corporate
security intelligence platform. I need to build the Network IDS module (Member 3).

## Project context
- Backend: Python 3.13 + FastAPI running on port 8000
- Database: PostgreSQL 19, DB name: sentinelx_db, user: sentinelx_user, pass: sentinelx_pass
- My module folder: backend/modules/network_ids/
- Files I must create: __init__.py, detector.py, router.py

## Shared files already built (DO NOT MODIFY)
- backend/database.py, models.py, schemas.py, main.py

## CRITICAL — Member 1 (DLP) needs your login data
Member 1's DLP module has a login_events table that it uses for:
  1. Impossible travel detection
  2. New location detection
  3. Building employee behaviour baselines

The login_events table schema is:
  id (int PK), employee_id (str), ip_address (str), city (str),
  country (str, default India), latitude (float), longitude (float),
  success (bool), timestamp (datetime)

YOU must populate this table with real login events from your network monitoring.
When you detect a login event (success or failure), INSERT a row into login_events.

Member 1 queries this table like:
  SELECT * FROM login_events
  WHERE employee_id = 'EMP104'
  ORDER BY timestamp DESC
  LIMIT 1

So your login events MUST include city and timestamp accurately.

## Database tables
All your alerts go into security_alerts with module = "network_ids"
You also write to login_events (shared with Member 1)

## Alert JSON format
{
  "employee_id": "EMP104",
  "module": "network_ids",
  "event_type": "brute_force_login",
  "severity": "critical",
  "risk_score": 90.0,
  "status": "open",
  "details": {
    "ip_address": "10.0.0.99",
    "city": "Mumbai",
    "failed_attempts": 12,
    "success": false
  }
}

## Event types to use
  brute_force_login, suspicious_ip, failed_login_spike,
  unauthorized_port_scan, vpn_anomaly

## Router prefix: /network
  POST /network/analyze — analyze a login/network event
  GET  /network/alerts  — all network_ids alerts
  GET  /network/summary — counts by severity

## What to register in main.py
Uncomment:
  from modules.network_ids.router import router as network_router
  app.include_router(network_router)

## Employees and their normal IPs (from Member 1's seed data)
  EMP101: 192.168.1.10, 192.168.1.11 — Bengaluru
  EMP102: 192.168.1.20, 192.168.1.21 — Bengaluru
  EMP103: 192.168.1.30               — Bengaluru
  EMP104: 192.168.1.40               — Bengaluru
  EMP105: 192.168.1.50, 192.168.1.51 — Bengaluru, Hubli

Any login from IPs outside these ranges = suspicious

================================================================================
PROMPT FOR MEMBER 4 (UEBA + Central Dashboard)
================================================================================

I am working on a team project called SentinelX — an AI-powered corporate
security intelligence platform. I need to build the UEBA module AND the central
dashboard (Member 4).

## Project context
- Backend: Python 3.13 + FastAPI on port 8000
- Frontend: React on port 3000
- Database: PostgreSQL 19, sentinelx_db
- My module folder: backend/modules/ueba/
- Also leads: backend/core/ — alert correlation + risk scoring

## What's already built by other members

### Member 1 (DLP) endpoints — READY TO USE
  GET  /dlp/summary
       Returns: { total_alerts, by_severity: {critical,high,medium,low}, open, under_investigation, resolved }

  GET  /dlp/alerts
       Returns: array of alerts, each with:
       { id, employee_id, module:"dlp", event_type, severity, risk_score,
         timestamp, status, details: { file_name, file_domain, classification,
         flags: [...], clearance_check, domain_authorized, after_hours,
         city, impossible_travel, new_location } }

  GET  /dlp/alerts/{employee_id}
       Returns all DLP alerts for one employee

  GET  /dlp/explain/{alert_id}
       Returns: { why_flagged: [...], recommendations: [...], flags: [...] }
       USE THIS for your correlation explanation

  GET  /dlp/baseline/{employee_id}
       Returns: { avg_daily_downloads, avg_daily_accesses,
                  usual_login_hour_start, usual_login_hour_end,
                  usual_cities, primary_domains }

  PATCH /dlp/alerts/{id}/status?new_status=under_investigation
       Updates alert status — call this from your dashboard

## Database tables Member 4 owns
  risk_scores: id, employee_id, score (float), contributing_modules (JSON), timestamp

## What Member 4 must build

### backend/modules/ueba/
  - detector.py — behaviour anomaly detection
  - router.py   — /ueba/* endpoints
  - Prefix: /ueba

### backend/core/
  - alert_engine.py — correlate alerts from all 4 modules
  - risk_scorer.py  — calculate unified employee risk score

### Correlation logic
  Query security_alerts WHERE employee_id = X across ALL modules
  If same employee has alerts from 2+ modules = coordinated incident
  Risk score formula (suggested):
    base = max risk_score across all alerts
    bonus = +10 per additional module that flagged same employee
    final = min(base + bonus, 100)

### Central dashboard endpoints needed
  GET /core/employee-risk/{employee_id}
      Returns unified risk score + all alerts from all modules

  GET /core/incidents
      Returns employees flagged by 2+ modules (coordinated incidents)

  GET /core/summary
      Returns counts from all 4 modules combined

## Shared alert format (all modules follow this)
{
  "employee_id": "EMP104",
  "module": "dlp|email_threat|network_ids|ueba",
  "event_type": "string",
  "severity": "low|medium|high|critical",
  "risk_score": 0-100,
  "timestamp": "ISO8601",
  "status": "open|under_investigation|resolved",
  "details": {}
}

## Employees in system
  EMP101 - Michael Scott  - Management - dlp_permission: restricted (highest)
  EMP102 - Dwight Schrute - Sales       - dlp_permission: confidential
  EMP103 - Jim Halpert    - Sales       - dlp_permission: internal
  EMP104 - Ryan Howard    - Temp        - dlp_permission: internal (most suspicious)
  EMP105 - Angela Martin  - Accounting  - dlp_permission: confidential

## Current DLP alerts in system (for correlation reference)
  EMP104: clearance_violation (score 45)
  EMP104: clearance_violation + domain_violation (score 80)
  EMP101: bulk_download (score 30)
  EMP104: external_transfer — ALL flags (score 100)
  EMP103: clearance_violation + after_hours + new_location (score 90)
  EMP102: impossible_travel (score 40)

EMP104 has 3 DLP alerts — highest risk employee. Your UEBA should flag him.

## Frontend dashboard must show
  1. Header: total alerts across all modules
  2. Four module panels: DLP / Email / Network / UEBA — each with alert count
  3. Employee risk table: each employee with unified risk score
  4. Coordinated incidents panel: employees flagged by 2+ modules
  5. Alert detail view: click alert → show explanation from /dlp/explain/{id}
  6. Status update: buttons to mark alerts under_investigation / resolved

## What NOT to build
  Do NOT build a separate DLP frontend — Member 1 has their own at port 5500
  Your dashboard at port 3000 is the CENTRAL view only
