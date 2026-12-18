# SentinelX — AI-Powered Corporate Security Intelligence

## Project Structure
```
backend/
├── main.py           # FastAPI entry point (DO NOT MODIFY without team discussion)
├── database.py       # DB connection (DO NOT MODIFY)
├── models.py         # Shared DB tables (DO NOT MODIFY without team discussion)
├── schemas.py        # Shared Pydantic schemas (DO NOT MODIFY without team discussion)
├── modules/
│   ├── dlp/          # Member 1 - Confidential data protection
│   ├── network_ids/  # Member 3 - Unauthorized access detection
│   └── ueba/         # Member 4 - Insider threat analytics
└── core/             # Shared alert correlation (Member 4 leads)
```

## Shared Config
| Setting | Value |
|---|---|
| DB name | `sentinelx_db` |
| DB user | `sentinelx_user` |
| DB password | `sentinelx_pass` |
| Backend port | `8000` |
| Frontend port | `3000` |

## Setup (every member runs this after cloning)

```bash
# 1. Create virtual environment
python -m venv venv

# 2. Activate it
# Windows:
venv\Scripts\activate
# Mac/Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r backend/requirements.txt

# 4. Create .env file in project root (copy from .env.example)
# Fill in your DB credentials

# 5. Run backend
cd backend
python -m uvicorn main:app --reload
```

## Each Member's Responsibility

### Member 1 (DLP) — DONE
- `backend/modules/dlp/classifier.py` — file classification
- `backend/modules/dlp/detector.py`   — DLP threat detection
- `backend/modules/dlp/router.py`     — `/dlp/*` endpoints

### Member 2 (Email Threat)
- Full implementation is in `backend/modules/email_threat/`; `backend/main.py` mounts both the detailed analysis API and shared `/email/*` alert routes.
- Run `python -m uvicorn main:app --reload` from `backend/`, then open `http://localhost:8000/api/email_threat/ui` or `/docs`.
- For an isolated Member 2 demo instead, run `python member2_standalone.py` from `backend/`; it uses an ignored local SQLite database unless a shared database is configured.
- The analyzer checks sender, message text, URLs, attachments, images/OCR, and optional employee-directory mismatches. It reports model confidence, suspicious-level percentage, heuristic threat score, and a safe/unsafe meter. Scores are advisory, not calibrated probabilities.
- Directory lookup is opt-in (`SENTINELX_ENABLE_EMPLOYEE_LOOKUP=true`) and requires an authorized CSV/XLSX path in `SENTINELX_EMPLOYEE_DIRECTORY`. Users can register with a password of at least 12 characters; accounts remain pending until the one designated manager approves them in the UI. Approved users see only employee ID, department, role, and status. The manager signs in with `SENTINELX_EMPLOYEE_LOOKUP_USERNAME` and `SENTINELX_EMPLOYEE_LOOKUP_PASSWORD` (minimum 16 characters) and alone can see complete records and approve/deny registrations. Configure manager credentials through a secret manager or untracked environment settings; never commit them. Sessions use HttpOnly/SameSite cookies, and directory responses are non-cacheable. Use HTTPS for any non-loopback deployment.
- For standalone use, put `SENTINELX_ENABLE_EMPLOYEE_LOOKUP=true`, `SENTINELX_EMPLOYEE_DIRECTORY=/absolute/path/to/authorized-directory.xlsx`, `SENTINELX_EMPLOYEE_LOOKUP_USERNAME=your-manager-name`, and a unique `SENTINELX_EMPLOYEE_LOOKUP_PASSWORD` of at least 16 characters in the ignored repository-root `.env` file. The standalone runner loads it on startup. The manager account is provisioned from those settings; do not register that username as a normal user.
- Suspicious and phishing results are mirrored to the shared `security_alerts` table. Face scanning detects/counts face presence only and does not identify people. Supplied SPF/DKIM/DMARC header claims are unverified.
- Run module tests from `backend/` with `python -m unittest discover -s tests -v`. The generated classifier artifact can be rebuilt with `python train_email_model.py` from `backend/`.
- Do not commit the supplied employee workbook or local email-alert database: they can contain sensitive personal/message data. The blank CSV template, synthetic sample messages, code, tests, and generated synthetic model artifact are included.

### Member 3 (Network IDS)
- Work inside `backend/modules/network_ids/`
- Create: `__init__.py`, `detector.py`, `router.py`
- Register router in `main.py` by uncommenting the network_router line
- All alerts must use the `AlertOut` schema from `schemas.py`

### Member 4 (UEBA)
- Work inside `backend/modules/ueba/`
- Create: `__init__.py`, `detector.py`, `router.py`
- Also leads `backend/core/` — alert correlation and risk scoring
- Register router in `main.py` by uncommenting the ueba_router line
- All alerts must use the `AlertOut` schema from `schemas.py`

## Alert JSON Format (ALL modules must follow this)
```json
{
  "employee_id": "EMP104",
  "module": "dlp",
  "event_type": "bulk_download",
  "severity": "high",
  "risk_score": 85.0,
  "timestamp": "2025-12-17T10:00:00+00:00",
  "status": "open",
  "details": {}
}
```

## Git Workflow
- Each member works in their own module folder only
- Never modify `main.py`, `database.py`, `models.py`, `schemas.py` without telling the team
- Branch naming: `member-1-dlp`, `member-2-email`, `member-3-network`, `member-4-ueba`
- Merge into `master` only after testing

## Backend usage
Start the backend from `backend/` with `python -m uvicorn main:app --reload`. API docs are available at `http://localhost:8000/docs`.
