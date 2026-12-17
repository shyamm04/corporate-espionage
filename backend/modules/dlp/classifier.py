# Document classification rules
CONFIDENTIAL_KEYWORDS = [
    "sales", "revenue", "confidential", "client", "contract",
    "pricing", "forecast", "quarterly", "annual_report", "payroll"
]

CLASSIFICATION_LEVELS = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

def classify_file(file_name: str) -> str:
    name_lower = file_name.lower()
    if any(kw in name_lower for kw in ["confidential", "restricted", "secret"]):
        return "restricted"
    if any(kw in name_lower for kw in CONFIDENTIAL_KEYWORDS):
        return "confidential"
    if any(kw in name_lower for kw in ["internal", "draft", "wip"]):
        return "internal"
    return "public"

def get_classification_level(classification: str) -> int:
    return CLASSIFICATION_LEVELS.get(classification, 0)
