from sqlalchemy import create_engine, or_
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


SEARCH_RESULT_LIMIT = 100


def _escape_like(value: str) -> str:
    # %, _ and \ typed by the user are literal characters, not LIKE wildcards
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    # The search text is a bound parameter, never part of the SQL, and only the caller's own scans are searched.
    # models imports Base from this module, so it is imported here rather than at the top.
    import models

    pattern = f"%{_escape_like(query)}%"
    scan = models.ScanResult
    return (
        db.query(scan)
        .filter(
            scan.owner_id == owner_id,
            or_(
                scan.title.ilike(pattern, escape="\\"),
                scan.description.ilike(pattern, escape="\\"),
                scan.cve_id.ilike(pattern, escape="\\"),
            ),
        )
        .order_by(scan.id)
        .limit(SEARCH_RESULT_LIMIT)
        .all()
    )
