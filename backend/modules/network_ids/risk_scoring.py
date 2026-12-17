WEIGHTS = {
    "repeated_failed_logins": 40,
    "unfamiliar_ip": 30,
    "success_after_failures": 15,
    "off_hours_login": 15,
}


def calculate_risk_score(flags: list[str]) -> int:
    score = sum(WEIGHTS.get(f, 0) for f in flags)
    return min(score, 100)


def severity_from_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"
