# Known trusted IPs per employee. Extend as needed.
TRUSTED_IPS: dict[str, set[str]] = {
    "EMP101": {"192.168.1.10", "10.0.0.1"},
    "EMP202": {"10.0.0.5", "192.168.1.20"},
    "EMP208": {"192.168.1.10"},
    "EMP305": {"10.0.0.8"},
}


def is_known_ip(employee_id: str, ip: str) -> bool:
    return ip in TRUSTED_IPS.get(employee_id, set())


def get_unfamiliar_ips(employee_id: str, events: list[dict]) -> list[str]:
    return [e["ip_address"] for e in events if not is_known_ip(employee_id, e["ip_address"])]
