"""Rule-based phishing URL analyzer.

The analyzer only inspects the text of a URL. It never opens, visits or
resolves the address, so scanning a malicious link is always safe.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlparse

MAX_URL_LENGTH = 2048

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "shorturl.at",
    "goo.gl", "buff.ly", "rebrand.ly", "t.ly", "rb.gy", "tiny.cc", "s.id", "v.gd",
    "shorte.st", "adf.ly", "bl.ink", "lnkd.in", "qr.ae",
}

SENSITIVE_WORDS = {
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "banking", "password", "confirm", "wallet",
    "payment", "billing", "invoice", "unlock", "suspended", "recover", "authenticate",
    "webscr", "credential", "support", "alert",
}

# TLDs that are cheap or free to register and appear often in abuse reports.
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "country",
    "work", "loan", "men", "gdn", "kim", "review", "racing", "download", "stream",
    "rest", "fit", "cam", "monster", "icu", "buzz", "cyou", "sbs", "quest", "bar",
}

# Brand keyword -> domains the brand actually owns.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "goo.gl"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "office365": {"office.com", "microsoft.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "dropbox": {"dropbox.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "adobe": {"adobe.com"},
    "docusign": {"docusign.com", "docusign.net"},
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".vbs", ".jar", ".ps1", ".dmg",
    ".pkg", ".com", ".pif", ".hta",
}

REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "redirect_url", "next", "return",
                   "returnurl", "goto", "target", "dest", "destination", "continue"}

SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go"}

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})

LEVELS = (
    (55, "High Risk", "high"),
    (25, "Suspicious", "medium"),
    (0, "Low Risk", "low"),
)


def _registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def _parse_ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    # Decimal (3232235777) or hex (0xC0A80101) encoded IPv4.
    try:
        value = int(host, 16) if host.startswith("0x") else int(host)
        if 0 < value < 2 ** 32:
            return ipaddress.IPv4Address(value)
    except ValueError:
        pass
    return None


def _normalize(raw_url: str):
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Please enter a URL.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise ValueError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")
    if any(c.isspace() for c in raw_url):
        raise ValueError("A URL cannot contain spaces.")
    candidate = raw_url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url) else "http://" + raw_url
    parsed = urlparse(candidate)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("The URL has an invalid port number.") from None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid web address, such as example.com.")
    host = parsed.hostname.lower().rstrip(".")
    if "." not in host and _parse_ip(host) is None and host != "localhost":
        raise ValueError("Enter a full domain name, such as example.com.")
    return raw_url, candidate, parsed, host, port


def analyze_url(raw_url: str, live: bool = False) -> dict:
    """Return a risk report for a URL.

    The URL itself is never opened. With live=True the report also includes
    real-time threat intelligence (phishing feeds, domain age, DNS).
    """
    raw_url, candidate, parsed, host, port = _normalize(raw_url)
    lower = raw_url.lower()
    scheme = parsed.scheme.lower()
    path = parsed.path or "/"
    ip = _parse_ip(host)
    registered = host if ip else _registered_domain(host)
    tld = "" if ip else host.rsplit(".", 1)[-1]
    subdomain = "" if ip else host[: -len(registered)].rstrip(".")
    domain_label = registered.split(".")[0] if not ip else ""

    checks: list[dict] = []

    def check(cid, title, category, weight, failed, detail_fail, detail_pass):
        checks.append({
            "id": cid,
            "title": title,
            "category": category,
            "weight": weight,
            "status": "fail" if failed else "pass",
            "passed": not failed,
            "detail": detail_fail if failed else detail_pass,
        })

    # --- Connection -------------------------------------------------------
    check("https", "Encrypted connection", "Connection", 10, scheme != "https",
          "The link uses plain HTTP, so traffic can be read or altered in transit.",
          "The link uses HTTPS.")
    check("port", "Standard port", "Connection", 10, port not in (None, 80, 443),
          f"The link points to unusual port {port}.",
          "No unusual port is specified.")

    # --- Domain -----------------------------------------------------------
    check("ip_host", "Uses a domain name", "Domain", 25, ip is not None,
          "The link uses a raw IP address instead of a domain name.",
          "The link uses a regular domain name.")
    check("punycode", "No disguised characters", "Domain", 20, "xn--" in host,
          "The domain contains punycode, which can imitate letters from other alphabets.",
          "No internationalised (punycode) characters found.")
    check("tld", "Trusted top-level domain", "Domain", 15, tld in SUSPICIOUS_TLDS,
          f"The .{tld} ending is often used in abuse campaigns.",
          f"The .{tld or 'ip'} ending is not on the high-abuse list.")
    check("hyphens", "Few hyphens in domain", "Domain", 10, host.count("-") >= 2,
          f"The domain contains {host.count('-')} hyphens, common in fake domains.",
          "The domain does not use many hyphens.")
    sub_count = len(subdomain.split(".")) if subdomain else 0
    check("subdomains", "Reasonable subdomain depth", "Domain", 10, sub_count >= 3,
          f"The domain has {sub_count} subdomain levels, which can bury the real domain.",
          "The subdomain depth looks normal.")
    letters = re.sub(r"[^a-z0-9]", "", domain_label)
    entropy = _shannon_entropy(letters)
    digits = sum(c.isdigit() for c in letters)
    vowel_ratio = sum(c in "aeiou" for c in letters) / max(len(letters), 1)
    consonant_run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", letters)), default=0)
    random_looking = (
        digits >= 4
        or consonant_run >= 6
        or (len(letters) >= 12 and entropy > 3.7 and vowel_ratio < 0.25)
    )
    check("entropy", "Readable domain name", "Domain", 10, random_looking,
          "The domain looks randomly generated.",
          "The domain name looks readable.")
    check("shortener", "Direct link", "Domain", 15, host in SHORTENERS or registered in SHORTENERS,
          "A link-shortening service hides where this link really goes.",
          "The link is not shortened.")

    # --- Impersonation ----------------------------------------------------
    impersonated = None
    lookalike = None
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    leet_tokens = [t.translate(LEET).replace("rn", "m").replace("vv", "w") for t in tokens]

    def mentions(brand, words):
        # Short brands must match a whole word to avoid hits like "purchase" -> "chase".
        if len(brand) < 6:
            return brand in words
        return any(brand in w for w in words)

    for brand, owned in BRANDS.items():
        if registered in owned:
            continue
        if mentions(brand, tokens):
            impersonated = impersonated or brand
        elif mentions(brand, leet_tokens):
            lookalike = lookalike or brand
    check("brand", "No brand impersonation", "Impersonation", 35, impersonated is not None,
          f"Mentions \"{impersonated}\" but is not hosted on an official {impersonated} domain.",
          "No well-known brand name is used outside its official domain.")
    check("lookalike", "No lookalike spelling", "Impersonation", 40, lookalike is not None,
          f"The domain imitates \"{lookalike}\" using swapped characters (e.g. 0 for o).",
          "No character-swapped brand names detected.")
    nested = re.search(r"(^|\.)[a-z0-9-]+\.(com|net|org|gov|edu|co)(\.|$)", subdomain) if subdomain else None
    check("nested_domain", "No fake domain in subdomain", "Impersonation", 15, nested is not None,
          f"The subdomain \"{subdomain}\" imitates a full web address; the real site is {registered}.",
          "The subdomain does not imitate another web address.")
    found_words = sorted(w for w in SENSITIVE_WORDS if w in lower)
    check("keywords", "No bait keywords", "Impersonation", 10, bool(found_words),
          "Contains words used to pressure victims: " + ", ".join(found_words[:5]) + ".",
          "No common phishing bait words found.")
    target_brand = impersonated or lookalike
    check("bait_combo", "No brand + credential bait", "Impersonation", 20, bool(target_brand and found_words),
          f"Combines the \"{target_brand}\" name with credential bait ({', '.join(found_words[:3])}): the classic phishing pattern.",
          "No combination of a brand name and credential-bait words.")
    check("https_token", "No fake security wording", "Impersonation", 10,
          "https" in host or "https" in path.lower() or "ssl" in host.split(".")[0],
          "The text \"https\" or \"ssl\" is placed inside the address to look secure.",
          "No fake security wording inside the address.")

    # --- Structure --------------------------------------------------------
    check("at_symbol", "No '@' trick", "Structure", 20, "@" in parsed.netloc,
          "An '@' in the address makes the browser ignore everything before it.",
          "No '@' character in the host part.")
    check("length", "Reasonable length", "Structure", 8, len(raw_url) > 75,
          f"The URL is {len(raw_url)} characters long, which can hide the real domain.",
          f"The URL length ({len(raw_url)} characters) is normal.")
    double_slash = "//" in path
    check("double_slash", "No hidden redirect path", "Structure", 10, double_slash,
          "The path contains '//', a pattern used to chain redirects.",
          "The path has no '//' redirect pattern.")
    redirect_hits = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        target = unquote(v)
        if k.lower() in REDIRECT_PARAMS and re.match(r"^(https?:)?//", target):
            target_host = (urlparse(target if "//" != target[:2] else "http:" + target).hostname or "").lower()
            # Forwarding inside the same site (e.g. accounts.google.com -> mail.google.com) is normal.
            if target_host and _registered_domain(target_host) != registered:
                redirect_hits.append(k)
    check("open_redirect", "No open redirect", "Structure", 10, bool(redirect_hits),
          f"The '{redirect_hits[0] if redirect_hits else ''}' parameter forwards to another website.",
          "No parameter forwards to another website.")
    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", raw_url))
    check("encoding", "Little obfuscation", "Structure", 10, encoded >= 6,
          f"The URL contains {encoded} percent-encoded characters that obscure its content.",
          "The URL is not heavily encoded.")
    ext = ""
    m = re.search(r"(\.[a-z0-9]{2,4})$", path.lower())
    if m:
        ext = m.group(1)
    check("download", "No executable download", "Structure", 20, ext in DANGEROUS_EXTENSIONS,
          f"The link points directly to a {ext} file that can run on your device.",
          "The link does not point to an executable file.")

    intel_info = None
    if live:
        from . import intel  # local import keeps the analyzer usable on its own

        live_list, intel_info = intel.live_checks(candidate, host, registered, ip is not None)
        checks = live_list + checks

    failed = [c for c in checks if c["status"] == "fail"]
    score = min(sum(c["weight"] for c in failed), 100)
    level, level_key = next((name, key) for threshold, name, key in LEVELS if score >= threshold)

    blocklisted = any(c["id"] == "feed" and c["status"] == "fail" for c in checks)
    if blocklisted:
        verdict = "Confirmed phishing: this link is on a live phishing blocklist. Do not open it."
    elif level_key == "high":
        verdict = "Do not open this link. It shows several strong signs of phishing."
    elif level_key == "medium":
        verdict = "Be careful. Verify the sender and the real domain before opening this link."
    else:
        verdict = "No strong warning signs found. Still confirm you trust the source."

    return {
        "url": raw_url,
        "risk_score": score,
        "risk_level": level,
        "level_key": level_key,
        "verdict": verdict,
        "reasons": [c["detail"] for c in failed] or ["No warning signs were found by these checks."],
        "checks": checks,
        "summary": {
            "total": len(checks),
            "passed": sum(c["status"] == "pass" for c in checks),
            "failed": len(failed),
            "skipped": sum(c["status"] == "skip" for c in checks),
        },
        "live": live,
        "blocklisted": blocklisted,
        "intel": intel_info,
        "anatomy": {
            "scheme": scheme,
            "subdomain": subdomain,
            "domain": registered,
            "tld": tld,
            "port": port,
            "path": path,
            "query": parsed.query,
            "fragment": parsed.fragment,
        },
        "note": "This is a rule-based estimate from the URL text only, not proof that a site is safe or malicious.",
    }
