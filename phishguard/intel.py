"""Live threat intelligence.

* Phishing feeds  - Phishing Army (aggregates PhishTank, OpenPhish, CERT.PL, urlscan.io …)
                    and the OpenPhish community feed. Downloaded in the background,
                    cached on disk and refreshed automatically.
* Domain age      - registration date from RDAP (the modern WHOIS) via rdap.org.
* DNS             - whether the host resolves, and whether it points to a private address.

None of these open the scanned page. Only the domain name is sent to rdap.org and DNS.
Set LIVE_CHECKS=0 to turn all network lookups off.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone

log = logging.getLogger("phishguard.intel")

ENABLED = os.getenv("LIVE_CHECKS", "1") != "0"
CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "instance", "feeds")
USER_AGENT = "ThreatLens/2.2 (educational phishing URL scanner)"
LOOKUP_TIMEOUT = float(os.getenv("LIVE_TIMEOUT", "6"))

FEEDS = {
    "phishing_army": {
        "name": "Phishing Army",
        "url": "https://phishing.army/download/phishing_army_blocklist.txt",
        "kind": "domains",
        "refresh": 4 * 3600,
    },
    "openphish": {
        "name": "OpenPhish",
        "url": "https://openphish.com/feed.txt",
        "kind": "urls",
        "refresh": 2 * 3600,
    },
}

# Popular sites that host user content: a listing of one sub-site must not flag the whole parent.
SHARED_PARENTS = {
    "google.com", "github.io", "github.com", "microsoft.com", "apple.com", "amazon.com", "amazonaws.com",
    "cloudfront.net", "azurewebsites.net", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "herokuapp.com", "blogspot.com", "wordpress.com", "wixsite.com",
    "weebly.com", "000webhostapp.com", "glitch.me", "repl.co", "sharepoint.com", "dropbox.com",
    "googleusercontent.com", "appspot.com", "ngrok.io", "ngrok-free.app", "duckdns.org",
}

_executor = ThreadPoolExecutor(max_workers=24, thread_name_prefix="intel")
_lock = threading.Lock()
_hosts: dict[str, str] = {}          # host -> feed key
_urls: dict[str, str] = {}           # normalized url -> feed key
_status = {key: {"name": f["name"], "entries": 0, "updated": None, "error": None} for key, f in FEEDS.items()}
_rdap_cache: dict[str, tuple[float, dict]] = {}
_listeners: list = []


def on_feed_update(callback) -> None:
    _listeners.append(callback)


def _norm_url(url: str) -> str:
    url = url.strip().lower()
    for prefix in ("https://", "http://"):
        if url.startswith(prefix):
            url = url[len(prefix):]
    return url.rstrip("/")


# ------------------------------------------------------------------ feeds
def _parse(kind: str, text: str):
    hosts, urls = set(), set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if kind == "domains":
            hosts.add(line.lower().lstrip("*.").rstrip("."))
        else:
            urls.add(_norm_url(line))
            host = _norm_url(line).split("/", 1)[0].split(":", 1)[0].split("@")[-1]
            if host:
                hosts.add(host)
    return hosts, urls


def _install(key: str, text: str, updated: float) -> None:
    hosts, urls = _parse(FEEDS[key]["kind"], text)
    with _lock:
        for h in [h for h, k in _hosts.items() if k == key]:
            del _hosts[h]
        for u in [u for u, k in _urls.items() if k == key]:
            del _urls[u]
        for h in hosts:
            _hosts.setdefault(h, key)
        for u in urls:
            _urls.setdefault(u, key)
        _status[key].update(entries=len(hosts) if FEEDS[key]["kind"] == "domains" else len(urls),
                            updated=datetime.fromtimestamp(updated, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            error=None)


def _cache_path(key: str) -> str:
    return os.path.join(CACHE_DIR, key + ".txt")


def _download(key: str) -> None:
    feed = FEEDS[key]
    try:
        req = urllib.request.Request(feed["url"], headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=90) as resp:
            text = resp.read().decode("utf-8", "replace")
        if len(text.splitlines()) < 10:
            raise ValueError("feed looks empty")
        os.makedirs(CACHE_DIR, exist_ok=True)
        tmp = _cache_path(key) + ".part"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, _cache_path(key))
        _install(key, text, time.time())
        log.info("Feed %s updated: %s entries", key, _status[key]["entries"])
    except Exception as exc:  # network problems must never break scanning
        _status[key]["error"] = str(exc)[:200]
        log.warning("Feed %s update failed: %s", key, exc)
    for cb in _listeners:
        try:
            cb(feed_status())
        except Exception:
            pass


def _refresher() -> None:
    while True:
        for key, feed in FEEDS.items():
            path = _cache_path(key)
            age = time.time() - os.path.getmtime(path) if os.path.exists(path) else None
            if age is None or age > feed["refresh"]:
                _download(key)
        time.sleep(300)


_started = False


def start() -> None:
    """Load cached feeds immediately, then keep them fresh in a background thread."""
    global _started
    if _started:
        return
    _started = True
    for key in FEEDS:
        path = _cache_path(key)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                _install(key, fh.read(), os.path.getmtime(path))
    if ENABLED:
        threading.Thread(target=_refresher, name="feed-refresher", daemon=True).start()


def load_feed_text(key: str, text: str) -> None:
    """Install feed data directly (used by tests)."""
    _install(key, text, time.time())


def feed_status() -> dict:
    with _lock:
        feeds = [dict(v, key=k) for k, v in _status.items()]
    return {"enabled": ENABLED, "feeds": feeds, "total_entries": sum(f["entries"] for f in feeds)}


def feed_lookup(url: str, host: str, registered: str):
    """Return (feed key, matched value) if the URL or its host is on a phishing feed."""
    with _lock:
        if not _hosts and not _urls:
            return None, None
        hit = _urls.get(_norm_url(url))
        if hit:
            return hit, _norm_url(url)
        labels = host.split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if i > 0 and candidate in SHARED_PARENTS:
                break
            hit = _hosts.get(candidate)
            if hit:
                return hit, candidate
            if candidate == registered:
                break
    return None, None


def feeds_loaded() -> bool:
    with _lock:
        return bool(_hosts or _urls)


# ------------------------------------------------------------- domain age
def _rdap(domain: str) -> dict:
    cached = _rdap_cache.get(domain)
    if cached and time.time() - cached[0] < 24 * 3600:
        return cached[1]
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=LOOKUP_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        created = next((e.get("eventDate") for e in data.get("events", [])
                        if e.get("eventAction") == "registration"), None)
        result = {"found": True, "created": created}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            result = {"found": False, "created": None}
        else:
            raise
    _rdap_cache[domain] = (time.time(), result)
    return result


def _age_days(created: str | None):
    if not created:
        return None
    try:
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).days
    except ValueError:
        return None


# --------------------------------------------------------------------- dns
def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({i[4][0] for i in infos})


# ------------------------------------------------------------------ checks
def live_checks(url: str, host: str, registered: str, is_ip: bool) -> tuple[list[dict], dict]:
    """Run the live lookups in parallel and turn them into scored checks."""
    checks: list[dict] = []
    info: dict = {}

    def add(cid, title, weight, status, detail):
        checks.append({"id": cid, "title": title, "category": "Threat intel", "weight": weight,
                       "status": status, "passed": status != "fail", "detail": detail})

    # 1. phishing feeds (local lookup, instant)
    key, match = feed_lookup(url, host, registered)
    if key:
        info["feed"] = {"source": FEEDS[key]["name"], "match": match}
        add("feed", "Not on phishing blocklists", 100, "fail",
            f"\"{match}\" is listed on the {FEEDS[key]['name']} live phishing feed.")
    elif feeds_loaded():
        total = feed_status()["total_entries"]
        add("feed", "Not on phishing blocklists", 100, "pass",
            f"Not found among {total:,} known phishing domains and URLs.")
    else:
        add("feed", "Not on phishing blocklists", 100, "skip", "Threat feeds are still downloading.")

    if not ENABLED:
        for cid, title in (("domain_age", "Established domain"), ("dns", "Domain resolves")):
            add(cid, title, 0, "skip", "Live lookups are turned off (LIVE_CHECKS=0).")
        return checks, info

    rdap_future = None if is_ip else _executor.submit(_rdap, registered)
    dns_future = _executor.submit(_resolve, host)
    deadline = time.monotonic() + LOOKUP_TIMEOUT + 0.5

    # 2. domain age
    if is_ip:
        add("domain_age", "Established domain", 0, "skip", "Not applicable to IP addresses.")
    else:
        try:
            rdap = rdap_future.result(timeout=max(0.1, deadline - time.monotonic()))
            age = _age_days(rdap["created"])
            info["domain_created"] = rdap["created"]
            info["domain_age_days"] = age
            if not rdap["found"]:
                add("domain_age", "Established domain", 20, "fail",
                    f"{registered} has no registration record, so it may be unregistered or already taken down.")
            elif age is None:
                add("domain_age", "Established domain", 0, "skip", f"The registry did not publish a creation date for {registered}.")
            elif age < 30:
                add("domain_age", "Established domain", 30, "fail",
                    f"{registered} was registered only {age} day{'s' if age != 1 else ''} ago. Most phishing domains are brand new.")
            elif age < 180:
                add("domain_age", "Established domain", 15, "fail",
                    f"{registered} is young: registered {age} days ago.")
            else:
                years = age / 365.25
                add("domain_age", "Established domain", 30, "pass",
                    f"{registered} was registered {years:.1f} years ago." if years >= 1 else f"{registered} was registered {age} days ago.")
        except (FutureTimeout, Exception) as exc:  # noqa: B014
            add("domain_age", "Established domain", 0, "skip", "Registration lookup timed out." if isinstance(exc, FutureTimeout)
                else "Registration data is not available for this domain.")

    # 3. DNS
    try:
        addrs = dns_future.result(timeout=max(0.1, deadline - time.monotonic()))
        info["ip_addresses"] = addrs[:6]
        if is_ip:
            add("dns", "Domain resolves", 0, "skip", "The link already uses an IP address.")
        elif not addrs:
            add("dns", "Domain resolves", 10, "fail", f"{host} does not resolve in DNS, so it is not set up or was taken down.")
        elif any(ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback for a in addrs):
            add("dns", "Domain resolves", 15, "fail", f"{host} points to a private network address ({addrs[0]}).")
        else:
            add("dns", "Domain resolves", 10, "pass", f"{host} resolves to {', '.join(addrs[:2])}.")
    except FutureTimeout:
        add("dns", "Domain resolves", 0, "skip", "DNS lookup timed out.")

    return checks, info


def submit(fn, *args):
    return _executor.submit(fn, *args)
