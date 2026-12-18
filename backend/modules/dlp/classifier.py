CLASSIFICATION_LEVELS = {
    "public": 1,
    "internal": 2,
    "confidential": 3,
    "restricted": 4,
}

# Keywords that determine file classification level
CLASSIFICATION_KEYWORDS = {
    "restricted":   ["restricted", "secret", "top_secret", "strategy", "board", "acquisition"],
    "confidential": ["confidential", "salary", "payroll", "contract", "client", "revenue",
                     "forecast", "audit", "tax", "pricing", "performance", "review"],
    "internal":     ["internal", "draft", "wip", "memo", "report", "budget", "pipeline",
                     "records", "recruitment", "licenses", "infrastructure", "network"],
}

# Keywords that determine file domain
DOMAIN_KEYWORDS = {
    "purchases":  ["purchase", "procurement", "vendor", "supplier", "invoice", "order", "contract", "client"],
    "sales":      ["sales", "revenue", "forecast", "deal", "crm", "lead", "pipeline", "pricing"],
    "hr":         ["payroll", "salary", "employee", "hr", "hiring", "leave", "appraisal"],
    "finance":    ["finance", "budget", "accounting", "audit", "tax", "balance", "profit"],
    "management": ["management", "strategy", "board", "executive", "policy", "annual_report", "quarterly"],
    "it":         ["it", "server", "network", "security", "software", "infrastructure"],
}

def classify_file(file_name: str) -> str:
    """Returns classification level of a file based on its name."""
    name = file_name.lower()
    for level, keywords in CLASSIFICATION_KEYWORDS.items():
        if any(kw in name for kw in keywords):
            return level
    return "public"

def get_classification_level(classification: str) -> int:
    return CLASSIFICATION_LEVELS.get(classification, 1)

def get_file_domain(file_name: str) -> str:
    """Returns the domain a file belongs to based on its name."""
    name = file_name.lower()
    for domain, keywords in DOMAIN_KEYWORDS.items():
        if any(kw in name for kw in keywords):
            return domain
    return "general"
