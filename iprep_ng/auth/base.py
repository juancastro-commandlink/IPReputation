from abc import ABC, abstractmethod
from typing import Optional


class BaseAuthProvider(ABC):
    """Abstract base for all authentication providers.

    To add a new provider (e.g. LDAP, SAML, OAuth):
      1. Subclass this and implement authenticate() and get_user().
      2. Set AUTH_PROVIDER in config / environment.
      3. Register in get_auth_provider() in this module.
    """

    @abstractmethod
    def authenticate(self, username: str, password: str) -> bool:
        """Return True if credentials are valid."""
        ...

    @abstractmethod
    def get_user(self, username: str) -> Optional[dict]:
        """Return user dict {username, is_admin} or None if not found."""
        ...


def get_auth_provider(app) -> BaseAuthProvider:
    """Factory: returns the configured auth provider for the given app."""
    from .basic import BasicAuthProvider
    from .ldap_stub import LDAPAuthProvider

    provider = app.config.get("AUTH_PROVIDER", "basic")
    if provider == "ldap":
        return LDAPAuthProvider(app.config)
    return BasicAuthProvider()
