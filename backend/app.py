"""Main Flask application entry point for ScamShield."""

import os
from pathlib import Path

from flask import Flask, jsonify
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from backend.database.models import User, db
from backend.routes.auth import auth_bp
from backend.routes.main import main_bp
from backend.routes.scanner import scanner_bp

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
DATABASE_PATH = BASE_DIR / "backend" / "database" / "scamshield.db"

login_manager = LoginManager()
csrf = CSRFProtect()


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    """Reload the logged-in user from the session ID."""
    return db.session.get(User, int(user_id))


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the ScamShield Flask application."""
    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
    )

    # Secret key signs session cookies and protects CSRF tokens.
    app.config["SECRET_KEY"] = os.environ.get(
        "SECRET_KEY", "dev-secret-key-change-before-production"
    )

    # Database configuration: use DATABASE_URL in production if set, else local SQLite.
    database_url = os.environ.get("DATABASE_URL")
    if database_url:
        if database_url.startswith("postgres://"):
            database_url = database_url.replace("postgres://", "postgresql://", 1)
        app.config["SQLALCHEMY_DATABASE_URI"] = database_url
    else:
        DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DATABASE_PATH}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # Harden session cookies against client-side script access and cross-site leaks.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    # Allow reverse-proxy domains (e.g. Vercel -> Render) while keeping CSRF token validation active.
    app.config["WTF_CSRF_SSL_STRICT"] = False

    if test_config:
        app.config.update(test_config)
    else:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scanner_bp)

    with app.app_context():
        db.create_all()

    @app.get("/health")
    def health():
        """Return server health status as JSON."""
        return jsonify({"status": "ok", "service": "ScamShield"})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
