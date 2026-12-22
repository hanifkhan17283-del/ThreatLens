"""Run ThreatLens locally:  python app.py  ->  http://127.0.0.1:3050"""

import os

from phishguard import create_app, db

app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "3050"))
    print(f"ThreatLens running on http://127.0.0.1:{port}  (database: {db.ENGINE})")
    app.run(host="127.0.0.1", port=port, debug=os.getenv("FLASK_DEBUG", "0") == "1")
