import logging
import os
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()

logger = logging.getLogger("cloudguard.database")


def _resolve_database_url() -> tuple[str, str]:
    raw_url = (os.getenv("DATABASE_URL") or "").strip().strip('"').strip("'")
    on_vercel = bool(os.getenv("VERCEL"))

    if not raw_url:
        if on_vercel:
            logger.warning(
                "DATABASE_URL is not set on Vercel. Falling back to ephemeral writable SQLite at /tmp/cloud_zero_trust.db. "
                "Set DATABASE_URL to PostgreSQL/Supabase for persistent production storage."
            )
            return "sqlite:////tmp/cloud_zero_trust.db", "sqlite_ephemeral_tmp"
        return "sqlite:///./cloud_zero_trust.db", "sqlite_connected"

    if raw_url.startswith("postgres://"):
        raw_url = raw_url.replace("postgres://", "postgresql://", 1)

    is_relative_sqlite = (
        raw_url.startswith("sqlite:///")
        and not raw_url.startswith("sqlite:////")
        and raw_url != "sqlite:///:memory:"
    )
    if on_vercel and is_relative_sqlite:
        logger.warning(
            "Relative SQLite DATABASE_URL points to read-only filesystem on Vercel. "
            "Falling back to ephemeral writable SQLite at /tmp/cloud_zero_trust.db."
        )
        return "sqlite:////tmp/cloud_zero_trust.db", "sqlite_ephemeral_tmp"

    mode = "sqlite_connected" if raw_url.startswith("sqlite") else "postgresql_configured"
    return raw_url, mode


DATABASE_URL, DATABASE_MODE = _resolve_database_url()

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
