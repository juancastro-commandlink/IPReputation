from typing import Optional
from .base import BaseAuthProvider


class LDAPAuthProvider(BaseAuthProvider):
    """LDAP authentication provider — scaffold only.

    To implement:
      pip install python-ldap  (or ldap3)

    Expected config keys:
      LDAP_SERVER, LDAP_PORT, LDAP_USE_TLS,
      LDAP_BIND_DN, LDAP_BIND_PASSWORD,
      LDAP_SEARCH_BASE, LDAP_USER_ATTR, LDAP_ADMIN_GROUP_DN

    Implementation steps:
      1. Bind to LDAP with service account (LDAP_BIND_DN / LDAP_BIND_PASSWORD)
      2. Search for user by LDAP_USER_ATTR = username under LDAP_SEARCH_BASE
      3. Attempt bind with found DN and supplied password
      4. Optionally check membership in LDAP_ADMIN_GROUP_DN for is_admin
    """

    def __init__(self, config: dict):
        self.config = config

    def authenticate(self, username: str, password: str) -> bool:
        raise NotImplementedError(
            "LDAP auth is not yet configured. "
            "Set AUTH_PROVIDER=basic or implement LDAPAuthProvider."
        )

    def get_user(self, username: str) -> Optional[dict]:
        raise NotImplementedError(
            "LDAP auth is not yet configured. "
            "Set AUTH_PROVIDER=basic or implement LDAPAuthProvider."
        )
