"""
Validation script — run from backend/ folder.
Tests Mahalanobis ML scoring across 24 scenarios, 4 employees.
Validates detector integration, rule independence, and login features.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import pickle
import numpy as np
from database import SessionLocal
from modules.dlp.ml_baseline import (
    get_anomaly_score, get_today_features,
    _extract_daily_features, get_feature_explanation, FEATURE_NAMES
)

db = SessionLocal()

# ── 1. Training data diagnostics ─────────────────────────────────────────────
print("=== 1. TRAINING DATA PER EMPLOYEE ===")
for emp in ["EMP101","EMP102","EMP103","EMP104","EMP105"]:
    with open(f"../models_store/{emp}_model.pkl","rb") as f:
        data = pickle.load(f)
    X = _extract_daily_features(emp, db)
    print(f"  {emp}  active_features={data['feature_names']}  dof={data['dof']}")
    for i, name in enumerate(FEATURE_NAMES):
        col = X[:, i]
        print(f"    {name:<20}: mean={col.mean():.1f}  std={col.std():.2f}  "
              f"min={col.min():.0f}  max={col.max():.0f}")

# ── 2. Extrapolation test — does score keep growing past training max? ────────
print()
print("=== 2. EXTRAPOLATION TEST (EMP103 downloads) ===")
print("  IsolationForest saturated at ~200. Mahalanobis should keep growing.")
print(f"  {'Files':>6}  {'Score':>6}")
print("  " + "-"*16)
for fc in [5, 20, 50, 100, 200, 500, 1000, 5000]:
    feat  = [fc, fc*2, 0, 1]  # [downloads, accesses, failed_logins, unique_cities]
    score = get_anomaly_score("EMP103", feat)
    print(f"  {fc:>6}  {score:>6}")

# ── 3. Login behaviour features ───────────────────────────────────────────────
print()
print("=== 3. LOGIN BEHAVIOUR FEATURES (EMP103) ===")
print("  Checking failed_logins and unique_cities variance in training:")
with open("../models_store/EMP103_model.pkl","rb") as f:
    d = pickle.load(f)
print(f"  Active features: {d['feature_names']}")
print()
print(f"  {'Scenario':<50}  {'Score':>6}")
print("  " + "-"*60)
# Build feature vectors manually to isolate login effects
from modules.dlp.ml_baseline import _extract_daily_features
X103 = _extract_daily_features("EMP103", db)
mean_dl = X103[:,0].mean(); mean_ac = X103[:,1].mean()

login_cases = [
    ([mean_dl, mean_ac, 0, 1], "normal volume, 0 failures, 1 city"),
    ([mean_dl, mean_ac, 3, 1], "normal volume, 3 failures, 1 city"),
    ([mean_dl, mean_ac, 0, 2], "normal volume, 0 failures, 2 cities"),
    ([mean_dl, mean_ac, 0, 1], "normal volume, 0 failures, 1 city (repeat)"),
    ([mean_dl, mean_ac, 5, 2], "normal volume, 5 failures, 2 cities"),
    ([mean_dl*10, mean_ac, 5, 2], "10x volume, 5 failures, 2 cities"),
]
for feat, label in login_cases:
    score = get_anomaly_score("EMP103", feat)
    print(f"  {label:<50}  {score:>6}")

# ── 4. 24-scenario test across 4 employees ───────────────────────────────────
print()
print("=== 4. 24-SCENARIO TEST ===")
# Use raw feature vectors [downloads, accesses, failed_logins] to avoid
# today's seeded DB rows polluting the totals.
# accesses ~ 2x downloads matches the seed data pattern.
scenarios = [
    ("EMP103", [5,   10,  0], "EMP103 | normal access 5 files"),
    ("EMP103", [12,  24,  0], "EMP103 | normal download 12 files"),
    ("EMP103", [20,  40,  0], "EMP103 | upper-normal 20 files"),
    ("EMP103", [30,  60,  0], "EMP103 | slightly above normal 30 files"),
    ("EMP103", [60,  120, 0], "EMP103 | 3x normal 60 files"),
    ("EMP103", [200, 400, 0], "EMP103 | 200 files wrong domain"),
    ("EMP103", [500, 1000,0], "EMP103 | 500 files extreme"),
    ("EMP103", [1000,2000,0], "EMP103 | 1000 files extreme"),
    ("EMP101", [10,  20,  0], "EMP101 | normal 10 files"),
    ("EMP101", [25,  50,  0], "EMP101 | upper-normal 25 files"),
    ("EMP101", [80,  160, 0], "EMP101 | 3x normal 80 files"),
    ("EMP101", [300, 600, 0], "EMP101 | 300 files wrong domain"),
    ("EMP104", [5,   10,  0], "EMP104 | normal 5 files"),
    ("EMP104", [15,  30,  0], "EMP104 | upper-normal 15 files"),
    ("EMP104", [50,  100, 0], "EMP104 | 3x normal 50 files"),
    ("EMP104", [200, 400, 0], "EMP104 | 200 files wrong domain"),
    ("EMP105", [8,   16,  0], "EMP105 | normal 8 files"),
    ("EMP105", [18,  36,  0], "EMP105 | upper-normal 18 files"),
    ("EMP105", [100, 200, 0], "EMP105 | 100 files"),
    ("EMP105", [400, 800, 0], "EMP105 | 400 files wrong domain"),
]

print(f"  {'Scenario':<50} {'Score':>6}  Threshold")
print("  " + "-"*72)
for emp, feat, label in scenarios:
    score = get_anomaly_score(emp, feat)
    flag  = "<-- TRIGGERS (>=75)" if score >= 75 else ""
    print(f"  {label:<50} {score:>6}  {flag}")

# ── 5. Feature z-scores on a suspicious event ────────────────────────────────
print()
print("=== 5. FEATURE Z-SCORES (explainability) ===")
feat = [200, 200, 0, 1]  # [downloads, accesses, failed_logins, unique_cities]
score = get_anomaly_score("EMP103", feat)
zscores = get_feature_explanation("EMP103", feat)
print(f"  EMP103 | 200 files, 2am | score={score}")
print(f"  Per-feature z-scores (how many std devs above this employee's normal):")
for name, z in zscores.items():
    print(f"    {name:<22}: {z:+.2f} std devs")

# ── 6. Detector integration check ────────────────────────────────────────────
print()
print("=== 6. DETECTOR INTEGRATION CHECK ===")
from modules.dlp.detector import get_ml_anomaly_score, analyze_file_event
from datetime import datetime, timezone

score_direct  = get_anomaly_score("EMP103", get_today_features("EMP103", 5, "access", "sales", db))
score_wrapper, _ = get_ml_anomaly_score("EMP103", 5, "access", "sales", db)
# Note: wrapper reads today's DB (may include seeded events), direct call uses clean vector
print(f"  Direct ml_baseline call:   {score_direct}")
print(f"  Via detector wrapper:      {score_wrapper}")
print(f"  Both return floats: {isinstance(score_direct, float) and isinstance(score_wrapper, float)}")

# ── 7. Rule independence ──────────────────────────────────────────────────────
print()
print("=== 7. RULE INDEPENDENCE — hard rules fire regardless of ML score ===")
daytime = datetime.now(timezone.utc).replace(hour=10, minute=0, second=0, microsecond=0)

rule_cases = [
    {"employee_id": "EMP104", "file_name": "Restricted_Client_Contracts.pdf",
     "action": "download", "destination": None, "file_count": 1,
     "city": "Bengaluru", "ip_address": "192.168.1.40"},
    {"employee_id": "EMP101", "file_name": "Confidential_Sales_Q4.xlsx",
     "action": "download", "destination": None, "file_count": 200,
     "city": "Bengaluru", "ip_address": "192.168.1.10"},
    {"employee_id": "EMP104", "file_name": "Confidential_Sales_Q4.xlsx",
     "action": "download", "destination": "personal_email", "file_count": 5,
     "city": "Bengaluru", "ip_address": "192.168.1.40"},
    {"employee_id": "EMP103", "file_name": "Sales_Pipeline_Q4.xlsx",
     "action": "access", "destination": None, "file_count": 5,
     "city": "Bengaluru", "ip_address": "192.168.1.30"},
]
for ev in rule_cases:
    result = analyze_file_event(ev, db, event_time=daytime)
    if result:
        print(f"  ALERT: {ev['employee_id']} | {result['event_type']} | "
              f"risk={result['risk_score']} | flags={result['details']['flags']} | "
              f"ml_score={result['details']['ml_anomaly_score']}")
    else:
        print(f"  CLEAN: {ev['employee_id']} | {ev['file_name']}")

db.close()
print()
print("=== DONE ===")
