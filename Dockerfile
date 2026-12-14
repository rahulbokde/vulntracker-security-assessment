# VulnTracker API (app/) production image.
# Build and run instructions: README.md, "Run with Docker".

# ---- Stage 1: install Python dependencies into an isolated virtual environment ----
FROM python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS deps

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
# pip and setuptools are only needed to install; removing them keeps them (and the packages they vendor) out of the image
RUN /opt/venv/bin/pip install --no-cache-dir --requirement /tmp/requirements.txt \
 && /opt/venv/bin/python -m pip uninstall --yes pip setuptools

# ---- Stage 2: runtime image (no build tooling, no pip cache) ----
FROM python:3.11.18-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS runtime

LABEL org.opencontainers.image.title="vulntracker-api" \
      org.opencontainers.image.description="VulnTracker FastAPI service" \
      org.opencontainers.image.source="https://github.com/rahulbokde/vulntracker-security-assessment"

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL="sqlite:////data/vulntracker.db"

# Debian security updates released after the base image was built (openssl, glibc and libzstd at the time of
# writing), and no packaging tools at runtime: the system Python's pip, setuptools and wheel are removed too
RUN export DEBIAN_FRONTEND=noninteractive \
 && apt-get update \
 && apt-get upgrade --yes --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && /usr/local/bin/python -m pip uninstall --yes pip setuptools wheel

# Fixed, unprivileged UID/GID so Kubernetes runAsNonRoot can verify the user
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app \
 && mkdir /data \
 && chown app:app /data

COPY --from=deps /opt/venv /opt/venv
# Code stays owned by root: the app user can read it but not modify it
COPY app/ /app/

WORKDIR /app
USER 10001:10001
EXPOSE 8000

# The slim image has no curl, so the probe uses Python's standard library
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
