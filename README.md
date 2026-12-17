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
│   ├── email_threat/ # Member 2 - Phishing detection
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
- Work inside `backend/modules/email_threat/`
- Create: `__init__.py`, `detector.py`, `router.py`
- Register router in `main.py` by uncommenting the email_router line
- All alerts must use the `AlertOut` schema from `schemas.py`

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
