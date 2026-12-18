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
    """Damerau-Levenshtein distance, counting adjacent transposition as one typo."""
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
            distances[i][j] = min(distances[i - 1][j] + 1,
                                  distances[i][j - 1] + 1,
                                  distances[i - 1][j - 1] + cost)
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2]
                    and a[i - 2] == b[j - 1]):
                distances[i][j] = min(distances[i][j], distances[i - 2][j - 2] + 1)
    return distances[-1][-1]


def _keyword_hits(text: str, keywords: list) -> tuple:
    """Count exact keyword hits and likely one- or two-edit word variants."""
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


def parse_raw_email(raw: str) -> dict:
    """Parse a raw .eml string into sender/subject/body/attachments/reply_to."""
    msg = message_from_string(raw, policy=policy.default)
    body, atts = "", []
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            atts.append(fn)
        elif part.get_content_type() in ("text/plain", "text/html") and not body:
            try:
                body = part.get_content()
            except Exception:
                body = str(part.get_payload())
    return {"sender": msg.get("From", ""), "reply_to": msg.get("Reply-To", ""),
            "subject": msg.get("Subject", ""), "body": body, "attachments": atts}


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


def analyze_sender(sender: str, reply_to: str = "") -> dict:
    name, addr = parseaddr(sender or "")
    addr = addr.strip().lower()
    domain = addr.split("@")[-1].lower() if "@" in addr else ""
    root = _root(domain) if domain else ""
    reasons = {"display_name_brand_mismatch": 0, "lookalike_domain": 0,
               "reply_to_mismatch": 0, "free_mail_brand": 0,
               "trusted_identity_impersonation": 0}
    notes = []
    trusted_emails = _trusted_identity_emails().get(_identity_key(name))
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
    return {"address": addr, "domain": domain, "display_name": name,
            "trusted_identity_match": bool(trusted_emails),
            "authorized_for_identity": addr in trusted_emails if trusted_emails else None,
            "flags": reasons, "notes": notes}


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


def extract_features(sender="", subject="", body="", attachments=None, reply_to="") -> dict:
    text = f"{subject}\n{body}"
    low = text.lower()
    urls = analyze_urls(text)
    snd = analyze_sender(sender, reply_to)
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
