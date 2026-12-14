import os

# Deployment settings come from the environment so the container can keep data in a writable volume
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
# HS256 needs a key of at least 256 bits
MIN_SECRET_KEY_BYTES = 32


def load_jwt_secret() -> str:
    # From a mounted secret file (Kubernetes, Docker) or, for local runs, an environment variable.
    # There is deliberately no fallback value: without a real key the app must not start.
    key_file = os.getenv("JWT_SECRET_KEY_FILE")
    if key_file:
        with open(key_file, encoding="utf-8") as fh:
            key = fh.read().strip()
    else:
        key = os.getenv("JWT_SECRET_KEY", "").strip()
    if len(key.encode()) < MIN_SECRET_KEY_BYTES:
        raise RuntimeError(
            f"JWT signing key is missing or shorter than {MIN_SECRET_KEY_BYTES} bytes: "
            "set JWT_SECRET_KEY_FILE (preferred) or JWT_SECRET_KEY"
        )
    return key


SECRET_KEY = load_jwt_secret()

NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")

# Share links: base URL comes from config, never from the request's Host header (callers control that header)
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")
SHARE_LINK_TTL_HOURS = 24
# A protected share link stops working after this many wrong passwords
SHARE_LINK_MAX_PASSWORD_ATTEMPTS = 5

# Browser origins allowed to call the API, comma-separated. Empty (the default) means no cross-origin access.
CORS_ALLOWED_ORIGINS = [o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]
