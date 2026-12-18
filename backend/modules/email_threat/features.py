"""Feature extraction: text, URL, sender-impersonation and attachment indicators."""
import json
import os
import re
from email import message_from_string, policy
from email.utils import parseaddr
from typing import Optional
from urllib.parse import urlparse

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
URGENCY = ["immediately", "urgent", "within 24 hours", "act now", "suspended", "suspend",
           "expire", "final notice", "last warning", "deactivated", "locked", "right away", "asap"]
CREDENTIAL = ["verify", "password", "credentials", "login", "log in", "sign in", "confirm your",
              "account", "security alert", "update your", "ssn", "pin", "otp"]
SPAM = ["winner", "won", "free", "prize", "lottery", "discount", "limited offer", "buy now",
        "cheap", "earn money", "make money", "click here", "unsubscribe", "congratulations", "bonus"]
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy"}
BAD_TLDS = {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support", "zip", "info"}
RISKY_EXT = {"exe", "scr", "bat", "cmd", "js", "vbs", "jar", "msi", "ps1", "hta", "iso", "lnk", "html", "htm"}
MACRO_EXT = {"docm", "xlsm", "pptm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz"}
BRANDS = {"paypal": "paypal.com", "microsoft": "microsoft.com", "office365": "microsoft.com",
          "google": "google.com", "amazon": "amazon.com", "apple": "apple.com",
          "netflix": "netflix.com", "dhl": "dhl.com", "linkedin": "linkedin.com",
          "hdfc": "hdfcbank.com", "sbi": "sbi.co.in", "icici": "icicibank.com"}
FEATURE_NAMES = [
    "n_urls", "has_ip_url", "has_shortener", "has_at_url", "has_bad_tld", "has_http_only",
    "has_punycode", "deep_subdomain", "brand_in_url_mismatch", "long_url",
    "urgency_hits", "credential_hits", "spam_hits", "exclaims", "caps_ratio",
    "display_name_brand_mismatch", "lookalike_domain", "reply_to_mismatch", "free_mail_brand",
    "risky_attachment", "macro_attachment", "archive_attachment", "double_extension",
]
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me"}
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def email_address_error(value: str, field: str = "Email address") -> Optional[str]:
    """Return a user-facing validation message for a malformed mailbox, if any."""
    value = (value or "").strip()
    if not value:
        return None
    _, address = parseaddr(value)
    local, separator, domain = address.rpartition("@")
    if not separator or not local or not domain or not EMAIL_RE.fullmatch(address):
        return f"{field} looks invalid. Enter a complete address such as name@example.com."
    if len(address) > 254 or len(local) > 64 or ".." in local or local.startswith(".") or local.endswith("."):
        return f"{field} looks invalid. Check the mailbox name and domain."
    return None


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _typo_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein distance; counts adjacent transposition as one typo."""
    a, b = a.casefold(), b.casefold()
    rows, cols = len(a) + 1, len(b) + 1
    distances = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        distances[i][0] = i
    for j in range(cols):
        distances[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            distances[i][j] = min(
                distances[i - 1][j] + 1,
                distances[i][j - 1] + 1,
                distances[i - 1][j - 1] + cost,
            )
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2]
                    and a[i - 2] == b[j - 1]):
                distances[i][j] = min(distances[i][j], distances[i - 2][j - 2] + 1)
    return distances[-1][-1]


def _keyword_hits(text: str, keywords: list) -> tuple:
    """Count exact keyword hits and one-edit variants of individual words."""
    normalized = (text or "").casefold()
    tokens = re.findall(r"[a-z0-9]+", normalized)
    exact_hits = sum(keyword in normalized for keyword in keywords)
    typo_hits = 0
    for keyword in keywords:
        if keyword in normalized or " " in keyword or len(keyword) < 5:
            continue
        max_edits = 2 if len(keyword) >= 8 else 1
        if any(len(token) >= 5 and _typo_distance(keyword, token) <= max_edits for token in tokens):
            typo_hits += 1
    return min(exact_hits, 4), min(typo_hits, 4)


_LEET = str.maketrans("013458$", "oleasbs")


def _norm(s: str) -> str:
    return s.lower().translate(_LEET).replace("rn", "m").replace("vv", "w")


def _root(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _identity_key(value: str) -> str:
    """Normalize a display name for exact trusted-identity comparison."""
    return "".join(re.findall(r"[a-z0-9]+", (value or "").lower()))


def _trusted_identity_emails() -> dict:
    """Read optional JSON mapping of protected display names to allowed email addresses."""
    try:
        configured = json.loads(os.getenv("SENTINELX_TRUSTED_IDENTITIES", "{}"))
    except (TypeError, ValueError):
        return {}
    if not isinstance(configured, dict):
        return {}
    identities = {}
    for display_name, addresses in configured.items():
        if not isinstance(display_name, str):
            continue
        if isinstance(addresses, str):
            addresses = [addresses]
        if isinstance(addresses, list):
            identities[_identity_key(display_name)] = {
                parseaddr(address)[1].strip().lower()
                for address in addresses if isinstance(address, str) and parseaddr(address)[1]
            }
    return identities


def _employee_directory() -> dict:
    """Load the optional approved-sender registry without trusting malformed rows."""
    path = os.getenv("SENTINELX_EMPLOYEE_DIRECTORY", "").strip()
    if not path:
        return {}
    identities = {}
    try:
        for row in _directory_rows(path):
            canonical_address = parseaddr((row.get("email") or "").strip())[1]
            address = canonical_address.lower()
            employee_id = (row.get("employee_id") or "").strip()
            display_name = (row.get("name") or "").strip()
            if address and "@" in address and employee_id:
                identities[address] = {"employee_id": employee_id, "name": display_name,
                                       "canonical_email": canonical_address}
    except (OSError, UnicodeError, ValueError, ImportError):
        return {}
    return identities


def _directory_rows(path: str) -> list:
    """Read and normalize authorized CSV/XLSX employee-directory records."""
    import csv

    file_path = os.path.expanduser(path)
    if file_path.lower().endswith((".xlsx", ".xlsm")):
        import openpyxl
        workbook = openpyxl.load_workbook(file_path, read_only=True, data_only=True)
        try:
            sheet = workbook.active
            iterator = sheet.iter_rows(values_only=True)
            headers = next(iterator, None)
            if not headers:
                return []
            raw_rows = (dict(zip(headers, values)) for values in iterator)
            return [_normalize_employee_row(row) for row in raw_rows]
        finally:
            workbook.close()
    with open(file_path, newline="", encoding="utf-8-sig") as handle:
        return [_normalize_employee_row(row) for row in csv.DictReader(handle)]


def _normalize_employee_row(row: dict) -> dict:
    """Map common HR spreadsheet column labels to the minimal UI directory fields."""
    columns = {re.sub(r"[^a-z0-9]", "", str(key or "").lower()): value
               for key, value in row.items()}

    def value(*keys):
        for key in keys:
            candidate = columns.get(key)
            if candidate is not None and str(candidate).strip():
                return str(candidate).strip()
        return ""

    name = value("name", "fullname") or " ".join(
        part for part in (value("firstname", "givenname"), value("lastname", "surname", "familyname")) if part
    )
    return {
        "employee_id": value("employeeid", "empid", "id"),
        "name": name,
        "email": value("email", "emailgmail", "gmail", "emailaddress"),
        "department": value("department", "dept"),
        "role": value("role", "designation", "title", "jobtitle"),
        "location": value("location", "officelocation", "worklocation"),
        "status": value("status", "employeestatus", "employmentstatus"),
    }


def lookup_employee(employee_id: str) -> Optional[dict]:
    """Return a copied directory record for an exact employee ID, if unique."""
    path = os.getenv("SENTINELX_EMPLOYEE_DIRECTORY", "").strip()
    if not path or not employee_id:
        return None
    try:
        matches = [row for row in _directory_rows(path)
                   if row["employee_id"] == employee_id]
        # Ambiguous IDs must never select an arbitrary person.
        return matches[0] if len(matches) == 1 else None
    except (OSError, UnicodeError, ValueError, ImportError):
        return None


def employee_id_issue(employee_id: str) -> Optional[str]:
    """Describe likely ID case/character mistakes without returning another record."""
    path = os.getenv("SENTINELX_EMPLOYEE_DIRECTORY", "").strip()
    if not path or not employee_id:
        return None
    try:
        ids = [row["employee_id"] for row in _directory_rows(path) if row["employee_id"]]
    except (OSError, UnicodeError, ValueError, ImportError):
        return None
    if employee_id in ids:
        return None
    if any(known.casefold() == employee_id.casefold() for known in ids):
        return "Employee ID capitalization does not match the directory; use the exact uppercase/lowercase spelling."
    near_matches = [known for known in ids
                    if _typo_distance(known, employee_id) <= (2 if max(len(known), len(employee_id)) >= 7 else 1)]
    if len(near_matches) == 1:
        return "Employee ID appears to have one missing, additional, or changed character; check its spelling."
    if len(near_matches) > 1:
        return "Employee ID is ambiguous due to a possible spelling error; check its spelling and verify the exact ID with your directory administrator."
    return None


def _directory_match(sender: str, employee_id: str = "") -> dict:
    """Compare a sender to an explicitly configured employee directory."""
    directory = _employee_directory()
    if not directory:
        return {"configured": False, "matched": None, "similarity": None,
                "employee_id_match": None, "notes": []}
    name, address = parseaddr(sender or "")
    original_address = address.strip()
    address = original_address.lower()
    record = directory.get(address)
    if record:
        notes = []
        canonical_address = record.get("canonical_email", address)
        original_local = original_address.rpartition("@")[0]
        canonical_local = canonical_address.rpartition("@")[0]
        if original_local != canonical_local:
            notes.append("Sender mailbox capitalization differs from the directory; confirm the exact address")
        employee_id_match = not employee_id or employee_id == record["employee_id"]
        if not employee_id_match:
            notes.append("Employee ID does not match the registered sender")
        exact_match = employee_id_match and original_local == canonical_local
        return {"configured": True, "matched": exact_match,
                "similarity": 1.0, "employee_id_match": employee_id_match,
                "notes": notes}
    # Compare local part and domain separately; do not strip provider-specific
    # dots/plus tags or trust a near match as an identity.
    local, _, domain = address.partition("@")
    nearest = None
    nearest_distance = None
    near_matches = []
    for known_address, details in directory.items():
        known_local, _, known_domain = known_address.partition("@")
        local_distance = _typo_distance(local, known_local)
        domain_distance = _typo_distance(domain, known_domain)
        distance = local_distance + domain_distance
        allowed_edits = 2 if max(len(address), len(known_address)) >= 18 else 1
        if (distance <= allowed_edits
                and distance / max(len(address), len(known_address), 1) <= 0.08):
            near_matches.append((distance, known_address, details))
        if nearest_distance is None or distance < nearest_distance:
            nearest, nearest_distance = details, distance
    closest = [candidate for candidate in near_matches if candidate[0] == min(
        (item[0] for item in near_matches), default=-1)]
    notes = ["Sender address is not in the approved employee directory"]
    if len(closest) == 1:
        notes.append("Sender mailbox has a likely one- or two-character spelling/transposition difference; verify exact spelling")
    elif len(closest) > 1:
        notes.append("Sender mailbox is close to multiple directory entries; verify the exact address")
    elif name:
        name_key = _identity_key(name)
        if any(name_key and name_key == _identity_key(row["name"]) for row in directory.values()):
            notes.append("Display name matches a registered employee, but the sender mailbox does not")
    return {"configured": True, "matched": False,
            "similarity": round(1.0 - nearest_distance / max(len(address), 1), 3)
            if nearest is not None and nearest_distance is not None else 0.0,
            "employee_id_match": None,
            "notes": notes}


def parse_raw_email(raw: str) -> dict:
    """Parse a raw .eml string into sender/subject/body/attachments/reply_to."""
    if len(raw.encode("utf-8", errors="replace")) > 2 * 1024 * 1024:
        raise ValueError("Raw email exceeds the 2 MB limit.")
    msg = message_from_string(raw, policy=policy.default)
    body, atts = "", []
    parts = list(msg.walk())
    if len(parts) > 100:
        raise ValueError("Raw email contains too many MIME parts (maximum 100).")
    for part in parts:
        fn = part.get_filename()
        if fn:
            if len(atts) < 50:
                atts.append(fn[:255])
        elif part.get_content_type() in ("text/plain", "text/html") and not body:
            try:
                body = part.get_content()
            except Exception:
                body = str(part.get_payload())
            if not isinstance(body, str):
                body = str(body)
            body = body[:250_000]
    return {"sender": msg.get("From", ""), "reply_to": msg.get("Reply-To", ""),
            "subject": msg.get("Subject", ""), "body": body, "attachments": atts,
            "authentication": summarize_authentication_headers(msg)}


def summarize_authentication_headers(message) -> dict:
    """Summarize claimed SPF/DKIM/DMARC results without authenticating the header."""
    results = []
    for raw_value in message.get_all("Authentication-Results", []):
        value = str(raw_value).replace("\r", " ").replace("\n", " ")[:2000]
        methods = {}
        for method in ("spf", "dkim", "dmarc"):
            match = re.search(r"(?:^|[;\s])" + method + r"\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|unknown)", value, re.I)
            methods[method] = match.group(1).lower() if match else "not_reported"
        results.append({"methods": methods})
        if len(results) >= 10:
            break
    return {"header_present": bool(results), "claims": results,
            "verified": False,
            "note": "These are claims from the supplied message headers, not independently verified. Trust only results supplied by your authenticated mail gateway."}


def analyze_urls(text: str) -> list:
    out = []
    for u in URL_RE.findall(text or ""):
        u = u.rstrip(".,;")
        parsed_url = urlparse(u if "://" in u else "https://" + u)
        host = (parsed_url.hostname or "").lower()
        root = _root(host) if host else ""
        reasons = []
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            reasons.append("IP address used instead of a domain")
        if root in SHORTENERS:
            reasons.append("URL shortener hides the real destination")
        if "@" in u.split("//", 1)[-1].split("/")[0]:
            reasons.append("'@' trick in URL")
        if host.rsplit(".", 1)[-1] in BAD_TLDS:
            reasons.append("high-risk top-level domain")
        if u.lower().startswith("http://"):
            reasons.append("unencrypted HTTP link")
        if "xn--" in host:
            reasons.append("punycode (possible homograph attack)")
        if host.count(".") >= 4:
            reasons.append("unusually deep subdomain chain")
        for brand, official in BRANDS.items():
            if brand in host and root != official:
                reasons.append(f"mentions '{brand}' but is not {official}")
                break
        if len(u) > 100:
            reasons.append("very long URL")
        out.append({"url": u, "host": host, "reasons": reasons})
    return out


def analyze_sender(sender: str, reply_to: str = "", employee_id: str = "") -> dict:
    name, addr = parseaddr(sender or "")
    addr = addr.strip().lower()
    domain = addr.split("@")[-1].lower() if "@" in addr else ""
    root = _root(domain) if domain else ""
    reasons = {"display_name_brand_mismatch": 0, "lookalike_domain": 0,
               "reply_to_mismatch": 0, "free_mail_brand": 0,
               "trusted_identity_impersonation": 0}
    notes = []
    trusted_emails = _trusted_identity_emails().get(_identity_key(name))
    directory = _directory_match(sender, employee_id)
    if trusted_emails and addr not in trusted_emails:
        reasons["trusted_identity_impersonation"] = 1
        allowed = ", ".join(sorted(trusted_emails))
        notes.append(f"Display name '{name}' matches a protected identity but sender address {addr or 'is missing'} is not authorized (expected: {allowed})")
    label = (name + " " + addr.split("@")[0]).lower()
    for brand, official in BRANDS.items():
        if brand in label and root != official:
            reasons["display_name_brand_mismatch"] = 1
            notes.append(f"Display name claims '{brand}' but domain is {domain or 'unknown'}")
            if root in FREE_MAIL:
                reasons["free_mail_brand"] = 1
            break
    stem = root.split(".")[0]
    nstem = _norm(stem)
    for brand, official in BRANDS.items():
        o_stem = official.split(".")[0]
        if root != official and stem != o_stem and len(o_stem) > 4 and (_lev(nstem, o_stem) <= 2 or o_stem in nstem):
            reasons["lookalike_domain"] = 1
            notes.append(f"Domain '{root}' looks like '{official}'")
            break
    if reply_to:
        rd = parseaddr(reply_to)[1].split("@")[-1].lower()
        if rd and domain and _root(rd) != root:
            reasons["reply_to_mismatch"] = 1
            notes.append("Reply-To domain differs from sender domain")
    if directory["configured"] and not directory["matched"]:
        reasons["unregistered_employee_sender"] = 1
        notes.extend(directory["notes"])
    return {"address": addr, "domain": domain, "display_name": name,
            "trusted_identity_match": bool(trusted_emails),
            "authorized_for_identity": addr in trusted_emails if trusted_emails else None,
            "employee_directory": directory, "flags": reasons, "notes": notes}


def analyze_attachments(names: list) -> dict:
    risky = macro = archive = dbl = 0
    notes = []
    for n in names or []:
        parts = n.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in RISKY_EXT:
            risky = 1; notes.append(f"Executable/script attachment: {n}")
        if ext in MACRO_EXT:
            macro = 1; notes.append(f"Macro-enabled document: {n}")
        if ext in ARCHIVE_EXT:
            archive = 1; notes.append(f"Archive may hide malware: {n}")
        if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png"} and ext in RISKY_EXT | ARCHIVE_EXT:
            dbl = 1; notes.append(f"Double extension: {n}")
    return {"risky_attachment": risky, "macro_attachment": macro,
            "archive_attachment": archive, "double_extension": dbl, "notes": notes}


def extract_features(sender="", subject="", body="", attachments=None, reply_to="", employee_id="") -> dict:
    text = f"{subject}\n{body}"
    low = text.lower()
    urls = analyze_urls(text)
    snd = analyze_sender(sender, reply_to, employee_id)
    att = analyze_attachments(attachments or [])
    all_r = [r for u in urls for r in u["reasons"]]
    has = lambda s: int(any(s in r for r in all_r))
    letters = [c for c in text if c.isalpha()]
    urgency_hits, urgency_typos = _keyword_hits(low, URGENCY)
    credential_hits, credential_typos = _keyword_hits(low, CREDENTIAL)
    spam_hits, spam_typos = _keyword_hits(low, SPAM)
    f = {
        "n_urls": min(len(urls), 5),
        "has_ip_url": has("IP address"), "has_shortener": has("shortener"), "has_at_url": has("'@'"),
        "has_bad_tld": has("top-level"), "has_http_only": has("HTTP"), "has_punycode": has("punycode"),
        "deep_subdomain": has("subdomain"), "brand_in_url_mismatch": has("not "), "long_url": has("long URL"),
        "urgency_hits": urgency_hits, "urgency_typo_hits": urgency_typos,
        "credential_hits": credential_hits, "credential_typo_hits": credential_typos,
        "spam_hits": spam_hits, "spam_typo_hits": spam_typos,
        "exclaims": min(text.count("!"), 5),
        "caps_ratio": round(sum(c.isupper() for c in letters) / len(letters), 3) if letters else 0.0,
        **snd["flags"],
        **{k: att[k] for k in ("risky_attachment", "macro_attachment", "archive_attachment", "double_extension")},
    }
    vec = [float(f[n]) for n in FEATURE_NAMES]
    return {"vector": vec, "features": f, "urls": urls, "sender": snd, "attachments": att, "text": text}
