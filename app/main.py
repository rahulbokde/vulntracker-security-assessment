import hashlib
import logging
import re
import secrets
import uuid
from datetime import datetime, timedelta
from typing import List, Optional

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import models
from auth import create_access_token, get_current_user, get_password_hash, verify_password
from config import (
    CORS_ALLOWED_ORIGINS,
    NOTIFY_SERVICE_URL,
    PUBLIC_BASE_URL,
    SHARE_LINK_MAX_PASSWORD_ATTEMPTS,
    SHARE_LINK_TTL_HOURS,
)
from database import engine, get_db, search_scans_by_query

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Share tokens are credentials (and a ?password= may sit next to them), so share URLs are never logged in full
_SHARE_PATH = re.compile(r"^/+share/", re.IGNORECASE)


def _safe_path(path: str) -> str:
    return "/share/[redacted]" if _SHARE_PATH.match(path) else path


class _RedactShareLinks(logging.Filter):
    # Uvicorn access log arguments: client address, method, path with query string, HTTP version, status
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and len(record.args) == 5:
            client_addr, method, path, http_version, status_code = record.args
            record.args = (client_addr, method, _safe_path(str(path)), http_version, status_code)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactShareLinks())

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="VulnTracker API",
    description="Vulnerability tracking and management REST API",
    version="1.0.0",
)


# Cross-origin browser access only for origins listed in CORS_ALLOWED_ORIGINS, and never with credentials:
# the API authenticates with bearer tokens, not cookies
if CORS_ALLOWED_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOWED_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Share-Password"],
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    # Details stay in the server log under a random id; the client only gets the id to quote to support
    error_id = uuid.uuid4().hex
    logger.error(
        "Unhandled error %s on %s %s", error_id, request.method, _safe_path(request.url.path), exc_info=exc
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error", "error_id": error_id})


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class UserRegister(BaseModel):
    username: str
    email: str
    password: str


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    created_at: datetime

    class Config:
        from_attributes = True


class ScanCreate(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = "medium"
    cve_id: Optional[str] = None
    affected_component: str
    remediation_notes: Optional[str] = None


class ScanUpdate(BaseModel):
    status: Optional[str] = None
    remediation_notes: Optional[str] = None


class ScanOut(BaseModel):
    id: int
    title: str
    description: Optional[str]
    severity: str
    status: str
    cve_id: Optional[str]
    affected_component: str
    remediation_notes: Optional[str]
    owner_id: int
    created_at: datetime

    class Config:
        from_attributes = True


class ScanSearchOut(BaseModel):
    results: List[ScanOut]
    count: int


class ShareCreate(BaseModel):
    password: Optional[str] = Field(default=None, min_length=8, max_length=72)


class ShareCreated(BaseModel):
    share_url: str


class SharedScanOut(BaseModel):
    # What an outside reader may see: no internal ids, no owner
    title: str
    description: Optional[str]
    severity: str
    status: str
    cve_id: Optional[str]
    affected_component: str
    remediation_notes: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _fire_notify(event: str, payload: dict) -> None:
    try:
        httpx.post(
            f"{NOTIFY_SERVICE_URL}/notify",
            json={"event": event, "payload": payload},
            timeout=5.0,
        )
    except Exception as exc:
        logger.warning("Notification service unreachable: %s", exc)


def _hash_share_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.post("/auth/register", response_model=UserOut, status_code=201)
def register(payload: UserRegister, db: Session = Depends(get_db)):
    if db.query(models.User).filter(models.User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already registered")
    if db.query(models.User).filter(models.User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    user = models.User(
        username=payload.username,
        email=payload.email,
        hashed_password=get_password_hash(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post("/auth/login")
def login(payload: UserLogin, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        # Never log the password. %r escapes line breaks, so a crafted username cannot forge log lines.
        logger.warning("Failed login for username %r", payload.username)
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    logger.info("User %s logged in", user.id)
    token = create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}


# ---------------------------------------------------------------------------
# Scan routes
# ---------------------------------------------------------------------------

@app.get("/scans", response_model=List[ScanOut])
def list_scans(
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    return (
        db.query(models.ScanResult)
        .filter(models.ScanResult.owner_id == current_user.id)
        .offset(skip)
        .limit(limit)
        .all()
    )


@app.post("/scans", response_model=ScanOut, status_code=201)
def create_scan(
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    if payload.severity not in ("critical", "high", "medium", "low"):
        raise HTTPException(status_code=400, detail="severity must be critical | high | medium | low")
    scan = models.ScanResult(**payload.model_dump(), owner_id=current_user.id)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_fire_notify, "scan.created", {
        "id": scan.id,
        "title": scan.title,
        "severity": scan.severity,
        "owner": current_user.username,
    })
    return scan


@app.get("/scans/search", response_model=ScanSearchOut)
def search_scans(
    q: str = Query(max_length=100),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    if not q or len(q) < 2:
        raise HTTPException(status_code=400, detail="Search query must be at least 2 characters")
    results = search_scans_by_query(db, q, owner_id=current_user.id)
    return {"results": results, "count": len(results)}


@app.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    # Same owner check as update and delete: another user's scan is reported as not found
    scan = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_id,
        models.ScanResult.owner_id == current_user.id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.patch("/scans/{scan_id}", response_model=ScanOut)
def update_scan(
    scan_id: int,
    payload: ScanUpdate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    scan = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_id,
        models.ScanResult.owner_id == current_user.id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if payload.status is not None:
        if payload.status not in ("open", "in_progress", "resolved"):
            raise HTTPException(status_code=400, detail="status must be open | in_progress | resolved")
        scan.status = payload.status
    if payload.remediation_notes is not None:
        scan.remediation_notes = payload.remediation_notes
    scan.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_fire_notify, "scan.updated", {
        "id": scan.id,
        "title": scan.title,
        "status": scan.status,
        "owner": current_user.username,
    })
    return scan


@app.delete("/scans/{scan_id}", status_code=204)
def delete_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    scan = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_id,
        models.ScanResult.owner_id == current_user.id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()


# ---------------------------------------------------------------------------
# Shared report links
# ---------------------------------------------------------------------------

@app.post("/scans/{scan_id}/share", response_model=ShareCreated, status_code=201)
def create_share_link(
    scan_id: int,
    payload: Optional[ShareCreate] = None,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    scan = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_id,
        models.ScanResult.owner_id == current_user.id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    token = secrets.token_urlsafe(32)
    password = payload.password if payload else None
    link = models.ShareLink(
        token_hash=_hash_share_token(token),
        scan_id=scan.id,
        created_by=current_user.id,
        password_hash=get_password_hash(password) if password else None,
        expires_at=datetime.utcnow() + timedelta(hours=SHARE_LINK_TTL_HOURS),
    )
    db.add(link)
    db.commit()
    logger.info("Share link %s created for scan %s by user %s", link.id, scan.id, current_user.id)
    return {"share_url": f"{PUBLIC_BASE_URL}/share/{token}"}


def _check_share_password(db: Session, link: models.ShareLink, password: Optional[str]) -> None:
    if not password:
        raise HTTPException(status_code=401, detail="Password required or incorrect")
    # Reserve one attempt in a single UPDATE before the bcrypt check, so parallel guesses cannot exceed the limit
    reserved = (
        db.query(models.ShareLink)
        .filter(
            models.ShareLink.id == link.id,
            models.ShareLink.failed_attempts < SHARE_LINK_MAX_PASSWORD_ATTEMPTS,
        )
        .update({models.ShareLink.failed_attempts: models.ShareLink.failed_attempts + 1}, synchronize_session=False)
    )
    db.commit()
    if not reserved:
        logger.warning("Share link %s is locked after too many wrong passwords", link.id)
        raise HTTPException(status_code=404, detail="Share link not found or expired")
    if not verify_password(password, link.password_hash):
        logger.warning("Share link %s: wrong password", link.id)
        raise HTTPException(status_code=401, detail="Password required or incorrect")
    # Right password: give the reserved attempt back, so only wrong guesses count
    db.query(models.ShareLink).filter(models.ShareLink.id == link.id).update(
        {models.ShareLink.failed_attempts: models.ShareLink.failed_attempts - 1}, synchronize_session=False
    )
    db.commit()


@app.get("/share/{token}", response_model=SharedScanOut)
def read_shared_scan(
    token: str,
    response: Response,
    password: Optional[str] = Query(default=None, max_length=72),
    # Preferred over ?password=, because headers are not written to access logs or browser history
    x_share_password: Optional[str] = Header(default=None, max_length=72),
    db: Session = Depends(get_db),
):
    link = db.query(models.ShareLink).filter(
        models.ShareLink.token_hash == _hash_share_token(token),
    ).first()
    if not link or link.expires_at <= datetime.utcnow() or link.scan is None:
        raise HTTPException(status_code=404, detail="Share link not found or expired")
    if link.password_hash:
        _check_share_password(db, link, x_share_password or password)

    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    logger.info("Share link %s opened", link.id)
    return link.scan


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "service": "vulntracker-api"}
