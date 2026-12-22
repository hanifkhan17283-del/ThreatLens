"""Production entry point, e.g.:  gunicorn -w 2 -b 0.0.0.0:3050 wsgi:app"""
from phishguard import create_app

app = create_app()
