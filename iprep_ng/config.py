import os
from pathlib import Path

BASE_DIR = Path(__file__).parent

class Config:
    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
    PORT = int(os.environ.get("PORT", 5002))

    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'instance' / 'iprep_ng.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Output files
    OUTPUT_DIR = Path(os.environ.get("OUTPUT_DIR", BASE_DIR / "output"))

    # Sources config file
    SOURCES_FILE = Path(os.environ.get("SOURCES_FILE", BASE_DIR / "sources.json"))

    # Pipeline schedule (cron expression fields)
    PIPELINE_HOUR = int(os.environ.get("PIPELINE_HOUR", 2))
    PIPELINE_MINUTE = int(os.environ.get("PIPELINE_MINUTE", 0))

    # Safety: abort feed file replacement if entry count drops below these thresholds
    MIN_IP_ENTRIES = int(os.environ.get("MIN_IP_ENTRIES", 5000))
    MIN_URL_ENTRIES = int(os.environ.get("MIN_URL_ENTRIES", 500))

    # Auth provider: "basic" or "ldap"
    AUTH_PROVIDER = os.environ.get("AUTH_PROVIDER", "basic")

    # LDAP settings (used when AUTH_PROVIDER=ldap)
    LDAP_SERVER = os.environ.get("LDAP_SERVER", "")
    LDAP_PORT = int(os.environ.get("LDAP_PORT", 389))
    LDAP_USE_TLS = os.environ.get("LDAP_USE_TLS", "false").lower() == "true"
    LDAP_BIND_DN = os.environ.get("LDAP_BIND_DN", "")
    LDAP_BIND_PASSWORD = os.environ.get("LDAP_BIND_PASSWORD", "")
    LDAP_SEARCH_BASE = os.environ.get("LDAP_SEARCH_BASE", "")
    LDAP_USER_ATTR = os.environ.get("LDAP_USER_ATTR", "sAMAccountName")
    LDAP_ADMIN_GROUP_DN = os.environ.get("LDAP_ADMIN_GROUP_DN", "")

    # Server heartbeat: mark server offline after this many hours without check-in
    SERVER_OFFLINE_THRESHOLD_HOURS = int(os.environ.get("SERVER_OFFLINE_THRESHOLD_HOURS", 24))
    # Mark server outdated (past grace window) after this many hours behind
    SERVER_OUTDATED_THRESHOLD_HOURS = int(os.environ.get("SERVER_OUTDATED_THRESHOLD_HOURS", 6))


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False


config_map = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
}

def get_config():
    env = os.environ.get("FLASK_ENV", "development")
    return config_map.get(env, DevelopmentConfig)
