import os
import tempfile

import pytest

os.environ["DB_ENGINE"] = "sqlite"
os.environ["LIVE_CHECKS"] = "0"  # tests must not depend on the network
os.environ["SQLITE_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from phishguard import create_app, events, intel  # noqa: E402
from phishguard.analyzer import analyze_url  # noqa: E402


def failed(url):
    return {c["id"] for c in analyze_url(url)["checks"] if c["status"] == "fail"}


# ------------------------------------------------------------ analyzer
@pytest.mark.parametrize("url", ["https://github.com", "https://www.google.com/search?q=python",
                                 "https://en.wikipedia.org/wiki/Phishing", "https://www.purchase.com"])
def test_legitimate_urls_are_low_risk(url):
    result = analyze_url(url)
    assert result["risk_level"] == "Low Risk", result["reasons"]


def test_obvious_phishing_is_high_risk():
    result = analyze_url("http://paypal-secure-account.verify-login.xyz/webscr")
    assert result["risk_level"] == "High Risk"
    assert {"https", "brand", "tld", "hyphens", "keywords"} <= failed("http://paypal-secure-account.verify-login.xyz/webscr")


def test_ip_port_and_executable():
    assert {"ip_host", "port", "download"} <= failed("http://192.168.4.20:8080/update/invoice.exe")


def test_decimal_ip_is_detected():
    assert "ip_host" in failed("http://3232235777/login")


def test_lookalike_brand():
    assert "lookalike" in failed("https://www.g00gle-accounts.com/signin")


def test_official_brand_domain_not_flagged():
    assert "brand" not in failed("https://www.paypal.com/signin")
    assert "brand" not in failed("https://accounts.google.com")


def test_at_symbol_and_redirect():
    ids = failed("https://google.com@evil.example/?next=https://other-site.example")
    assert {"at_symbol", "open_redirect"} <= ids


def test_shortener_and_punycode():
    assert "shortener" in failed("https://bit.ly/abc")
    assert "punycode" in failed("https://xn--pypal-4ve.com")


def test_anatomy_and_summary():
    r = analyze_url("https://login.secure.example.co.uk:8443/a/b?x=1")
    assert r["anatomy"]["domain"] == "example.co.uk"
    assert r["anatomy"]["subdomain"] == "login.secure"
    assert r["anatomy"]["port"] == 8443
    assert r["summary"]["total"] == len(r["checks"])


@pytest.mark.parametrize("bad", ["", "   ", "not a url", "ftp://example.com", "localhost:99999", "x" * 3000, "hello"])
def test_invalid_input_raises(bad):
    with pytest.raises(ValueError):
        analyze_url(bad)


# ------------------------------------------------------------------ api
@pytest.fixture()
def client():
    app = create_app({"TESTING": True})
    with app.test_client() as c:
        c.delete("/api/history")
        yield c


@pytest.mark.parametrize("path", ["/", "/bulk", "/history", "/analytics", "/about"])
def test_pages_render(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    assert b"ThreatLens" in resp.data


def test_404_page(client):
    assert client.get("/nope").status_code == 404
    assert client.get("/api/nope").get_json()["error"]


def test_scan_saves_and_history_flow(client):
    resp = client.post("/api/scan", json={"url": "http://paypal-login.xyz"})
    data = resp.get_json()
    assert resp.status_code == 200 and data["id"]

    listing = client.get("/api/history").get_json()
    assert listing["total"] == 1 and listing["items"][0]["url"] == "http://paypal-login.xyz"

    detail = client.get(f"/api/history/{data['id']}").get_json()
    assert detail["checks"] and detail["scanned_at"].endswith("Z")

    assert client.get("/api/history?level=Low%20Risk").get_json()["total"] == 0
    assert client.get("/api/history?q=paypal").get_json()["total"] == 1

    csv = client.get("/api/history/export.csv")
    assert csv.status_code == 200 and b"paypal-login.xyz" in csv.data

    stats = client.get("/api/stats").get_json()
    assert stats["total"] == 1 and len(stats["timeline"]) == 14 and stats["top_checks"]

    assert client.delete(f"/api/history/{data['id']}").status_code == 200
    assert client.delete(f"/api/history/{data['id']}").status_code == 404


def test_scan_rejects_bad_input(client):
    assert client.post("/api/scan", json={"url": ""}).status_code == 400
    assert client.post("/api/scan", json={"url": 123}).status_code == 400
    assert client.post("/api/scan", data="nope").status_code == 400


def test_bulk_scan(client):
    resp = client.post("/api/scan/bulk", json={"urls": ["github.com", "bad url", "http://1.2.3.4/x.exe"]})
    results = resp.get_json()["results"]
    assert len(results) == 3 and "error" in results[1]
    assert client.post("/api/scan/bulk", json={"urls": ["a.com"] * 51}).status_code == 400


def test_health_and_headers(client):
    resp = client.get("/api/health")
    assert resp.get_json()["status"] == "ok"
    assert "Content-Security-Policy" in resp.headers


def test_same_site_redirect_not_flagged():
    assert "open_redirect" not in failed("https://accounts.google.com/signin?continue=https%3A%2F%2Fmail.google.com%2F")


def test_brand_hidden_in_subdomain_is_high_risk():
    for url in ("https://www.paypal.com.secure-login.ru", "https://appleid.apple.com.verify-session.info/login"):
        r = analyze_url(url)
        assert r["risk_level"] == "High Risk" and "nested_domain" in failed(url)



# --------------------------------------------------- prediction accuracy
@pytest.mark.parametrize("url", [
    "http://paypal-login.example.com/verify",
    "http://paypal-login.example.com",
    "https://www.g00gle-accounts.com/signin?next=https://evil.example",
    "https://apple.com.support-id.xyz",
    "https://microsoft-update.com",
])
def test_brand_phishing_patterns_are_high_risk(url):
    assert analyze_url(url)["risk_level"] == "High Risk"


@pytest.mark.parametrize("url", [
    "https://github.com/login", "https://www.paypal.com/signin", "https://www.bankofamerica.com/login",
    "https://accounts.google.com/signin/v2/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F",
    "https://stackoverflow.com", "https://cloudflareinsights.com",
])
def test_real_sites_stay_low_risk(url):
    assert analyze_url(url)["risk_level"] == "Low Risk"


# ------------------------------------------------------- live intel
def test_blocklisted_url_is_confirmed_phishing():
    intel.load_feed_text("phishing_army", "# header\n" + "\n".join(["evil-host.example.org"] + [f"x{i}.test" for i in range(20)]))
    r = analyze_url("https://login.evil-host.example.org/account", live=True)
    assert r["blocklisted"] and r["risk_score"] == 100 and r["risk_level"] == "High Risk"
    assert r["intel"]["feed"]["match"] == "evil-host.example.org"
    clean = analyze_url("https://github.com", live=True)
    assert not clean["blocklisted"] and clean["risk_level"] == "Low Risk"


def test_shared_hosting_parent_not_flagged():
    intel.load_feed_text("openphish", "\n".join(["https://bad-site.github.io/login"] + [f"https://y{i}.test/a" for i in range(20)]))
    assert analyze_url("https://bad-site.github.io/other", live=True)["blocklisted"]
    assert not analyze_url("https://good-site.github.io/", live=True)["blocklisted"]


def test_live_lookups_skipped_when_disabled():
    r = analyze_url("https://example.com", live=True)
    statuses = {c["id"]: c["status"] for c in r["checks"] if c["category"] == "Threat intel"}
    assert statuses["domain_age"] == "skip" and statuses["dns"] == "skip"
    assert r["summary"]["skipped"] >= 2


def test_preview_endpoint_is_not_saved(client):
    resp = client.post("/api/preview", json={"url": "http://paypal-login.example.com/verify"})
    data = resp.get_json()
    assert data["risk_level"] == "High Risk" and data["flags"]
    assert client.get("/api/history").get_json()["total"] == 0


def test_scan_publishes_live_event(client):
    gen = events.stream()
    assert next(gen).startswith("retry")
    client.post("/api/scan", json={"url": "github.com"})
    message = next(gen)
    assert message.startswith("event: scan") and "github.com" in message
    gen.close()


def test_intel_and_stream_endpoints(client):
    assert "feeds" in client.get("/api/intel").get_json()
    resp = client.get("/api/stream")
    assert resp.mimetype == "text/event-stream"
    first = next(resp.response)
    assert b"retry" in (first if isinstance(first, bytes) else first.encode())
    resp.close()


def test_public_mode_blocks_deletes(client, monkeypatch):
    from phishguard import routes
    monkeypatch.setattr(routes, "PUBLIC_MODE", True)
    sid = client.post("/api/scan", json={"url": "github.com"}).get_json()["id"]
    assert client.delete(f"/api/history/{sid}").status_code == 403
    assert client.delete("/api/history").status_code == 403
    assert client.get("/api/history").get_json()["total"] == 1
    page = client.get("/history").data
    assert b'data-public="1"' in page and b'id="clear-all"' not in page
