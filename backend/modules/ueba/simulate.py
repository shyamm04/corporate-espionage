"""
Standalone demo scenario injector.

Usage (from backend/ directory):
    python -m modules.ueba.simulate

Injects the EMP104 anomaly and prints the resulting risk score.
Useful for testing the full pipeline outside of the web API.
"""

from __future__ import annotations

import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger(__name__)


def main() -> None:
    """Inject the demo anomaly for EMP104 and print results."""
    employee_id = sys.argv[1] if len(sys.argv) > 1 else "EMP104"
    action = sys.argv[2] if len(sys.argv) > 2 else "inject"

    from db import SessionLocal
    from modules.ueba.service import inject_hero_anomaly, initialise, reset_demo

    db = SessionLocal()
    try:
        initialise(db)
        if action == "reset":
            reset_demo(db, employee_id)
            print(f"\n✓ Demo reset for {employee_id}. Normal data restored.\n")
        else:
            risk = inject_hero_anomaly(db, employee_id)
            print("\n" + "═" * 60)
            print(f"  Demo Scenario: {employee_id}")
            print(f"  Risk Score : {risk.score}/100  [{risk.level.upper()}]")
            print(f"  Recommendation: {risk.recommendation}")
            print("─" * 60)
            for c in risk.components:
                detected = "✓ DETECTED" if c.detected else "  normal"
                print(f"  {c.name:<35}  {c.points:>5.1f}/{c.max_points}  {detected}")
            print("═" * 60 + "\n")
    finally:
        db.close()


if __name__ == "__main__":
    main()
