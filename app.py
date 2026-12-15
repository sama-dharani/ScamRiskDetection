"""Root WSGI entry point for Render's default `gunicorn app:app` command."""

from backend.app import app

__all__ = ["app"]
