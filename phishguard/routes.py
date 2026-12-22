import csv
import io
import os
from datetime import datetime

from flask import Blueprint, Response, jsonify, render_template, request, stream_with_context

from . import __version__, db, events, intel
from .analyzer import analyze_url

pages = Blueprint("pages", __name__)
api = Blueprint("api", __name__)

MAX_BULK = 50
# Public demo mode: visitors can scan but not delete history.
PUBLIC_MODE = os.getenv("PUBLIC_MODE", "0") == "1"


def _deny_in_public_mode():
    if PUBLIC_MODE:
        return jsonify({"error": "Deleting scans is disabled in this public demo."}), 403
    return None


# ---------------------------------------------------------------- pages
@pages.route("/")
def scanner():
    return render_template("index.html", active="scanner")


@pages.route("/bulk")
def bulk():
    return render_template("bulk.html", active="bulk", max_bulk=MAX_BULK)


@pages.route("/history")
def history():
    return render_template("history.html", active="history")


@pages.route("/analytics")
def analytics():
    return render_template("analytics.html", active="analytics")


@pages.route("/about")
def about():
    return render_template("about.html", active="about")


# ------------------------------------------------------------------ api
def _json_body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _save_and_announce(result: dict) -> dict:
    result["id"] = db.save_scan(result)
    row = db.get_scan(result["id"])
    result["scanned_at"] = row["scanned_at"] if row else None
    events.publish("scan", {
        "id": result["id"], "url": result["url"], "domain": result["anatomy"]["domain"],
        "risk_score": result["risk_score"], "risk_level": result["risk_level"],
        "blocklisted": result.get("blocklisted", False), "scanned_at": result["scanned_at"],
    })
    return result


@api.post("/preview")
def preview():
    """Instant analysis while the user types: rules only, nothing is saved."""
    url = _json_body().get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "The url field must be text."}), 400
    try:
        result = analyze_url(url, live=False)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    failed = sorted((c for c in result["checks"] if c["status"] == "fail"), key=lambda c: -c["weight"])
    return jsonify({
        "risk_score": result["risk_score"], "risk_level": result["risk_level"], "level_key": result["level_key"],
        "domain": result["anatomy"]["domain"],
        "flags": [{"title": c["title"], "weight": c["weight"]} for c in failed[:4]],
    })


@api.post("/scan")
def scan():
    url = _json_body().get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "The url field must be text."}), 400
    try:
        result = analyze_url(url, live=True)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(_save_and_announce(result))


@api.post("/scan/bulk")
def scan_bulk():
    urls = _json_body().get("urls", [])
    if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
        return jsonify({"error": "Send a list of URLs."}), 400
    urls = [u.strip() for u in urls if u.strip()]
    if not urls:
        return jsonify({"error": "Add at least one URL."}), 400
    if len(urls) > MAX_BULK:
        return jsonify({"error": f"You can scan up to {MAX_BULK} URLs at a time."}), 400

    def run(url):
        try:
            return analyze_url(url, live=True)
        except ValueError as exc:
            return {"url": url, "error": str(exc)}

    # Live lookups run in parallel; results are saved in the original order.
    analysed = [f.result() for f in [intel.submit(run, u) for u in urls]]
    results = [r if "error" in r else _save_and_announce(r) for r in analysed]
    return jsonify({"results": results})


@api.get("/history")
def history_list():
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = min(max(request.args.get("per_page", 10, type=int), 1), 100)
    search = request.args.get("q", "").strip()[:200]
    level = request.args.get("level", "").strip()
    return jsonify(db.list_scans(page, per_page, search, level))


@api.get("/history/<int:scan_id>")
def history_item(scan_id):
    scan = db.get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify(scan)


@api.delete("/history/<int:scan_id>")
def history_delete(scan_id):
    if (denied := _deny_in_public_mode()):
        return denied
    if not db.delete_scan(scan_id):
        return jsonify({"error": "Scan not found."}), 404
    events.publish("deleted", {"id": scan_id})
    return jsonify({"deleted": scan_id})


@api.delete("/history")
def history_clear():
    if (denied := _deny_in_public_mode()):
        return denied
    db.clear_scans()
    events.publish("cleared", {})
    return jsonify({"cleared": True})


@api.get("/history/export.csv")
def history_export():
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "url", "domain", "risk_score", "risk_level", "reasons", "scanned_at_utc"])
    for row in db.all_scans():
        url = row["url"]
        if url[:1] in ("=", "+", "-", "@"):  # stop spreadsheet formula injection
            url = "'" + url
        writer.writerow([row["id"], url, row["domain"], row["risk_score"], row["risk_level"],
                         (row["reasons"] or "").replace("\n", " | "), row["scanned_at"]])
    filename = f"phishguard-history-{datetime.now():%Y%m%d-%H%M}.csv"
    return Response(buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@api.get("/stats")
def stats():
    return jsonify(db.stats())


@api.get("/health")
def health():
    db.query("SELECT 1 AS ok")
    return jsonify({"status": "ok", "version": __version__, "database": db.ENGINE,
                    "live_checks": intel.ENABLED, "live_clients": events.client_count()})


@api.get("/intel")
def intel_status():
    return jsonify(intel.feed_status())


@api.get("/stream")
def stream():
    """Server-Sent Events: pushes new scans, deletions and feed updates as they happen."""
    initial = [("intel", intel.feed_status())]
    response = Response(stream_with_context(events.stream(initial)), mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response
