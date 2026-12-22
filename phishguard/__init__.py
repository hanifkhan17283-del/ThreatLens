"""ThreatLens (Cybersecurity Intelligence): a real-time phishing URL detection web application."""

from dotenv import load_dotenv

load_dotenv()  # must run before the db module reads its settings

from flask import Flask, jsonify, render_template, request  # noqa: E402

from . import db, events, intel  # noqa: E402
from .analyzer import analyze_url  # noqa: E402

CHECK_COUNT = len(analyze_url("example.com")["checks"]) + 3  # + live: feeds, domain age, DNS

__version__ = "2.2.0"


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.update(JSON_SORT_KEYS=False, MAX_CONTENT_LENGTH=256 * 1024)
    if test_config:
        app.config.update(test_config)

    from .routes import api, pages

    app.register_blueprint(pages)
    app.register_blueprint(api, url_prefix="/api")

    @app.context_processor
    def inject_globals():
        from .routes import PUBLIC_MODE

        return {"app_version": __version__, "db_engine": db.ENGINE, "check_count": CHECK_COUNT,
                "public_mode": PUBLIC_MODE}

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
        )
        return response

    @app.errorhandler(404)
    def not_found(_):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found."}), 404
        return render_template("404.html", active=None), 404

    @app.errorhandler(413)
    def too_large(_):
        return jsonify({"error": "Request is too large."}), 413

    @app.errorhandler(db.DBError)
    def database_error(exc):
        app.logger.exception("Database error: %s", exc)
        hint = "Check your MySQL settings in .env." if db.ENGINE == "mysql" else "Check that the instance folder is writable."
        return jsonify({"error": f"Database is unavailable. {hint}"}), 503

    with app.app_context():
        db.init_db()

    if not app.config.get("TESTING"):
        intel.on_feed_update(lambda status: events.publish("intel", status))
        intel.start()

    return app
