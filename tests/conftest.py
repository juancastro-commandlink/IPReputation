"""Shared pytest fixtures."""
import sys
from pathlib import Path

# Make iprep_ng importable
sys.path.insert(0, str(Path(__file__).parent.parent / "iprep_ng"))

import pytest
from app import create_app
from models import db as _db, User, Source
from werkzeug.security import generate_password_hash


@pytest.fixture(scope="session")
def app():
    application = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "OUTPUT_DIR": Path("/tmp/iprep_ng_test_output"),
        "SOURCES_FILE": Path(__file__).parent.parent / "iprep_ng" / "sources.json",
        "MIN_IP_ENTRIES": 0,
        "MIN_URL_ENTRIES": 0,
        "WTF_CSRF_ENABLED": False,
    })
    yield application


@pytest.fixture(scope="session")
def db(app):
    with app.app_context():
        _db.create_all()
        yield _db
        _db.drop_all()


@pytest.fixture(scope="function")
def client(app, db):
    with app.app_context():
        with app.test_client() as c:
            yield c


@pytest.fixture(scope="session")
def auth_headers(app, db):
    """Returns Basic Auth headers for admin user."""
    import base64
    token = base64.b64encode(b"admin:admin").decode()
    return {"Authorization": f"Basic {token}"}
