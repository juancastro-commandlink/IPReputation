import functools
from typing import Optional

from flask import request, Response, g
from werkzeug.security import check_password_hash

from .base import BaseAuthProvider


class BasicAuthProvider(BaseAuthProvider):
    """HTTP Basic Auth backed by the local User table."""

    def authenticate(self, username: str, password: str) -> bool:
        from models import User
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            return True
        return False

    def get_user(self, username: str) -> Optional[dict]:
        from models import User
        user = User.query.filter_by(username=username).first()
        if user:
            return {"username": user.username, "is_admin": user.is_admin}
        return None


def _unauthorized():
    return Response(
        "Authentication required.",
        401,
        {"WWW-Authenticate": 'Basic realm="IPRep NG"'},
    )


def require_auth(f):
    """Decorator: enforces Basic Auth on a route."""
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        from flask import current_app
        auth = request.authorization
        if not auth:
            return _unauthorized()
        provider = current_app.extensions["auth_provider"]
        if not provider.authenticate(auth.username, auth.password):
            return _unauthorized()
        g.current_user = provider.get_user(auth.username)
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    """Decorator: enforces Basic Auth AND admin flag."""
    @functools.wraps(f)
    @require_auth
    def decorated(*args, **kwargs):
        if not g.current_user.get("is_admin"):
            return Response("Admin access required.", 403)
        return f(*args, **kwargs)
    return decorated
