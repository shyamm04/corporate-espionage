import csv
from datetime import datetime
from pathlib import Path

DATASET_PATH = Path(__file__).resolve().parents[2] / "datasets" / "sample_login_logs.csv"


def load_login_events(path: str = None) -> list[dict]:
    source = Path(path) if path else DATASET_PATH
    events = []
    with open(source, newline="") as f:
        for row in csv.DictReader(f):
            row["timestamp"] = datetime.fromisoformat(row["timestamp"])
            events.append(row)
    return events


def group_by_employee(events: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for e in events:
        grouped.setdefault(e["employee_id"], []).append(e)
    return grouped
