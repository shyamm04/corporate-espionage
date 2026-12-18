# SentinelX — UEBA Module (Member 4)
## Insider Threat Intelligence

> **⚠ Synthetic data only.** This prototype does not monitor real employees.  
> All anomaly indicators require human investigation — they are not proof of malicious intent.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Quick Start](#quick-start)
3. [Environment Variables](#environment-variables)
4. [API Reference](#api-reference)
5. [Scoring Model](#scoring-model)
6. [2-Minute Demo Script](#2-minute-demo-script)
7. [File Map](#file-map)
8. [Known Limitations](#known-limitations)

---

## Architecture

```mermaid
graph TD
    subgraph SentinelX Backend (port 8000)
        A[FastAPI main.py] --> R[/api/ueba — router.py]
        R --> S[service.py]
        S --> DG[data_generator.py]
        S --> BL[baseline.py]
        S --> AN[anomaly.py\nIsolation Forest]
        S --> RS[risk_scoring.py]
        S --> CO[correlation.py]
        S --> RP[repository.py]
    end

    subgraph PostgreSQL sentinelx_db
        RP --> T1[(ueba_activity)]
        RP --> T2[(ueba_baseline)]
        RP --> T3[(ueba_risk_scores)]
        RP --> T4[(alerts — shared)]
    end

    subgraph Frontend (port 3000)
        FE[frontend/ueba/index.html\nPlotly + vanilla JS]
    end

    FE -->|polls /summary every 10s| R
    FE -->|GET /employees| R
    FE -->|POST /simulate/EMP104| R
    CO -->|reads| T4
    AN -->|joblib model| ART[(artifacts/\nisolation_forest.joblib)]
```

**Pipeline flow for each employee:**

```
ueba_activity rows
       │
       ▼
baseline.py ──────────► ueba_baseline
(rolling 30d window,       (DB store)
 median/MAD robust)
       │
       ▼
anomaly.py ─────────────► Isolation Forest
(features = raw + z-scores)   (joblib model)
       │
       ▼
correlation.py ────────► alerts table (read-only for other modules)
       │
       ▼
risk_scoring.py ───────► EmployeeRisk
(0-100, explainable       (4 components)
 components)
       │
       ▼
repository.py ─────────► ueba_risk_scores
                          alerts (insert if medium/high)
```

---

## Quick Start

### Prerequisites

- Python 3.11+
- PostgreSQL running with database `sentinelx_db`, user `sentinelx_user`, password `sentinelx_pass`
- Node/npm **not required** — the frontend is a single static HTML file

### 1. Install dependencies

```bash
cd "sentinelx/backend"
pip install -r requirements.txt
```

### 2. Create the database (if it doesn't already exist)

```sql
CREATE DATABASE sentinelx_db;
CREATE USER sentinelx_user WITH PASSWORD 'sentinelx_pass';
GRANT ALL PRIVILEGES ON DATABASE sentinelx_db TO sentinelx_user;
```

### 3. Start the backend

```bash
cd backend/
uvicorn main:app --reload --port 8000
```

On first start, the backend automatically:
- Creates all UEBA tables (`ueba_activity`, `ueba_baseline`, `ueba_risk_scores`, `alerts`)
- Loads 60 days of synthetic activity data for 120 employees
- Tables are created idempotently — safe to restart

### 4. Run the initial pipeline

```bash
curl -X POST http://localhost:8000/api/ueba/run
```

Or open **http://localhost:8000/docs** and POST `/api/ueba/run` from the Swagger UI.

### 5. Open the dashboard

Open `frontend/ueba/index.html` directly in a browser (file:// or serve via any static server):

```bash
# Option A: open directly
open frontend/ueba/index.html

# Option B: serve on port 3000
cd frontend/ueba && python -m http.server 3000
```

### 6. Run tests

```bash
cd "sentinelx/"   # project root (where conftest.py lives)
pytest tests/ueba/ -v
```

### 7. Standalone demo injector (CLI)

```bash
cd backend/
python -m modules.ueba.simulate            # inject EMP104 anomaly
python -m modules.ueba.simulate EMP104 reset   # reset to normal
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db` | Full DB connection string |
| `UEBA_IF_CONTAMINATION` | `0.08` | Isolation Forest contamination parameter |
| `UEBA_MODEL_PATH` | `modules/ueba/artifacts/isolation_forest.joblib` | Where to save/load the trained model |
| `UEBA_CORR_WINDOW_HOURS` | `24` | Look-back window for cross-module alert correlation |
| `UEBA_USE_MOCK_ALERTS` | `false` | Set to `true` to use seeded mock alerts (no other modules needed) |
| `UEBA_DEDUP_WINDOW_HOURS` | `24` | Dedup window for alert emission |
| `FRONTEND_ORIGIN` | `http://localhost:3000` | CORS allowed origin |

---

## API Reference

Base URL: `http://localhost:8000/api/ueba`  
Interactive docs: `http://localhost:8000/docs`

| Method | Route | Description |
|---|---|---|
| GET | `/health` | Module health check — returns employee count |
| POST | `/run` | Run the full pipeline (baseline → anomaly → risk → alerts) |
| GET | `/summary` | Dashboard KPIs: employees, risk distribution, pending investigations |
| GET | `/employees` | Paginated employee list (sortable, filterable by level/search) |
| GET | `/employees/{employee_id}` | Full detail: 60-day history, baselines, component breakdown, correlated alerts |
| GET | `/alerts` | UEBA alerts (filter by severity, status, employee_id) |
| PATCH | `/alerts/{id}/status` | Advance status: `open → investigating → closed` |
| POST | `/simulate/{employee_id}` | Inject the demo anomaly scenario and re-score |
| POST | `/simulate/reset` | Reset demo employee to normal data |

---

## Scoring Model

> **⚠ Disclaimer:** The weights below are **illustrative starting points** chosen for demo clarity.  
> They are **not validated security thresholds** and must be calibrated by a security team  
> using organisation-specific data before any production use.

### Component Weights

| Component | Max Points | Trigger Metric(s) |
|---|---|---|
| Unusual file access | 25 | `files_accessed` z-score, `confidential_files_accessed` z-score |
| Abnormal login time | 20 | `login_hour` z-score + `off_hours_flag` |
| Bulk downloads | 30 | `downloads` z-score |
| Multi-module correlated alerts | 25 | Distinct modules × severity in CORR_WINDOW_HOURS |
| **Total** | **100** | |

### Risk Levels

| Score | Level | Recommendation |
|---|---|---|
| 0 – 39 | 🟢 Low | No action required |
| 40 – 69 | 🟡 Medium | Monitor and review activity |
| 70 – 100 | 🔴 High | **Escalate for human investigation** |

### How scoring works

Each component scales *smoothly* (sigmoid function) with the size of the deviation from the employee's personal 30-day baseline — it is not a binary flag.  A z-score of 3 produces ~50% of max points; a z-score of 8 produces ~95%.  This prevents single-threshold gaming and rewards gradual escalation.

The **Isolation Forest** trains on features that include each metric's robust z-score against the employee's own baseline.  A spike that is normal for a heavy user will not score as an anomaly.

---

## 2-Minute Demo Script

```
1. Open http://localhost:3000 (or file:///…/frontend/ueba/index.html)
   → ~120 employees visible in the risk table, mostly LOW (green badges).

2. Run the initial pipeline (if not already done):
   curl -X POST http://localhost:8000/api/ueba/run

3. Click on EMP104 in the table.
   → Drawer opens: 60 days of NORMAL activity.
   → Risk gauge: LOW.
   → Three 60-day charts show files, downloads and login hour all within
     the green baseline band.

4. Click "▶ Run Demo Scenario"
   → Anomaly injected: login 02:30, ~300 confidential files, ~150 downloads.
   → Score animates upward.
   → Risk gauge updates to 92/100 HIGH RISK.

5. Examine the components:
   ✓ Unusual file access: DETECTED (files=300 vs median≈7, z≈85)
   ✓ Abnormal login time: DETECTED (02:30, off-hours flag set)
   ✓ Bulk downloads:      DETECTED (150 vs median≈3, z≈73)
   ✓ Multi-module alerts: CORRELATED (DLP + Network IDS + Email)

6. See the correlated-alerts timeline at the bottom of the drawer.

7. Recommendation banner: "Escalate for human investigation."

8. Click "↺ Reset" to restore normal data for the next demo run.
```

---

## File Map

| File | Purpose | Deliverable |
|---|---|---|
| `backend/modules/ueba/config.py` | Weights, thresholds, env vars | All modules |
| `backend/modules/ueba/schemas.py` | Pydantic: Alert, EmployeeRisk, … | All modules |
| `backend/modules/ueba/data_generator.py` | Synthetic activity (seeded) | Behaviour Analytics Engine |
| `backend/modules/ueba/eda.py` | EDA plots + insight summary | Behaviour Analytics Engine |
| `backend/modules/ueba/baseline.py` | Per-employee 30-day baseline, robust z-score | Behaviour Analytics Engine |
| `backend/modules/ueba/anomaly.py` | Isolation Forest train/score/explain | Behaviour Analytics Engine |
| `backend/modules/ueba/risk_scoring.py` | 0-100 explainable risk model | Risk Scoring Model |
| `backend/modules/ueba/correlation.py` | Cross-module alert correlation | Correlation Logic |
| `backend/modules/ueba/repository.py` | DB read/write (all 4 tables) | All modules |
| `backend/modules/ueba/service.py` | Orchestrates the full pipeline | All modules |
| `backend/modules/ueba/router.py` | FastAPI APIRouter `/api/ueba` | Central Dashboard |
| `backend/modules/ueba/simulate.py` | Standalone demo injector | Central Dashboard |
| `frontend/ueba/index.html` | Plotly dashboard (dark SOC theme) | Central Dashboard |
| `tests/ueba/test_ueba.py` | Pytest test suite | All modules |

### Deliverable → File mapping

| Deliverable | Primary files |
|---|---|
| **Behaviour Analytics Engine** | `data_generator.py`, `eda.py`, `baseline.py`, `anomaly.py` |
| **Risk Scoring Model** | `risk_scoring.py`, `config.py` |
| **Correlation Logic** | `correlation.py` |
| **Central Dashboard** | `router.py`, `service.py`, `frontend/ueba/index.html` |

---

## Known Limitations

1. **Synthetic data only.** No real employee data is used or modelled.

2. **No authentication.** The API has no auth layer — add OAuth2/JWT before any real deployment.

3. **Single-day scoring.** The pipeline scores the most recent day only.  Time-series anomaly detection (e.g., LSTM, change-point detection) would catch slower exfiltration patterns.

4. **Model not incrementally trained.** The Isolation Forest is retrained from scratch on each pipeline run.  An online learning approach would be more suitable for production.

5. **False positive risk.** Legitimate events that deviate from personal baselines (month-end reporting, on-call rotations, project launches) can trigger alerts.  The scoring is designed for human review, not automated action.

6. **Weights not validated.** The component weights are illustrative.  A security team should calibrate them using historical true-positive and false-positive data.

7. **No data retention policy.** The prototype stores all synthetic data indefinitely.  A production system needs a data retention and purge policy.

8. **Cross-module correlation requires other modules.** Set `UEBA_USE_MOCK_ALERTS=true` to demo correlation without DLP, Email Threat, or Network IDS running.
