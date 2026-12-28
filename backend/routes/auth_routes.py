import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from auth import create_access_token, get_current_user, hash_password, verify_password
from database import get_db
from models import AuditLog, User
from observability.elk_logger import emit_log
from observability.metrics import record_auth_event
from schemas import LoginRequest, TokenResponse, UserCreate, UserRead

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
logger = logging.getLogger("cloudguard.auth")


def _safe_audit_log(db: Session, entry: AuditLog) -> None:
    try:
        db.add(entry)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Failed to write auth audit log entry")


def _safe_emit_log(db: Session, **kwargs) -> None:
    try:
        emit_log(db, **kwargs)
    except Exception:
        logger.exception("Failed to emit structured auth log")


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    raw_identifier = (payload.email or payload.username or "").strip()
    if not raw_identifier or not payload.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username/email and password are required",
        )

    identifier = raw_identifier.lower()
    try:
        user = db.query(User).filter(func.lower(User.email) == identifier).first()
        if not user and "@" not in identifier:
            user = (
                db.query(User)
                .filter(func.lower(User.email) == f"{identifier}@cloudguard.io")
                .first()
            )
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Database error while querying user during login")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable during authentication. Check server logs and DATABASE_URL.",
        )

    if not user or not verify_password(payload.password, user.hashed_password):
        record_auth_event("login_failed")
        _safe_audit_log(
            db,
            AuditLog(
                actor_email=raw_identifier,
                action="LOGIN_FAILED",
                resource="/api/auth/login",
                decision="DENY",
                severity="Warning",
                details="Invalid username/email or password attempt.",
            ),
        )
        _safe_emit_log(
            db,
            event_type="LOGIN_FAILED",
            message=f"Failed login attempt for '{raw_identifier}'.",
            category="authentication",
            level="Warning",
            actor_email=raw_identifier,
            method="POST",
            path="/api/auth/login",
            status_code=401,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password",
        )
    if not user.is_active:
        record_auth_event("login_failed")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")

    token = create_access_token(data={"sub": user.email, "role": user.role})
    record_auth_event("login_success")
    _safe_audit_log(
        db,
        AuditLog(
            actor_email=user.email,
            action="LOGIN_SUCCESS",
            resource="/api/auth/login",
            decision="ALLOW",
            severity="Info",
            details=f"User {user.email} ({user.role}) authenticated.",
        ),
    )
    _safe_emit_log(
        db,
        event_type="LOGIN_SUCCESS",
        message=f"User {user.email} ({user.role}) signed in.",
        category="authentication",
        level="Info",
        actor_email=user.email,
        method="POST",
        path="/api/auth/login",
        status_code=200,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
        },
    }


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(payload: UserCreate, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    if db.query(User).filter(func.lower(User.email) == email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    role = payload.role if payload.role in {"analyst", "viewer"} else "analyst"
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.add(
        AuditLog(
            actor_email=email,
            action="USER_REGISTERED",
            resource="/api/auth/register",
            decision="ALLOW",
            severity="Info",
            details=f"Registered new user with role '{role}'.",
        )
    )
    db.commit()
    db.refresh(user)
    return user


@router.post("/logout")
def logout(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    record_auth_event("logout")
    _safe_audit_log(
        db,
        AuditLog(
            actor_email=current_user.email,
            action="LOGOUT",
            resource="/api/auth/logout",
            decision="ALLOW",
            severity="Info",
            details=f"User {current_user.email} ({current_user.role}) signed out.",
        ),
    )
    _safe_emit_log(
        db,
        event_type="LOGOUT",
        message=f"User {current_user.email} signed out.",
        category="authentication",
        level="Info",
        actor_email=current_user.email,
        method="POST",
        path="/api/auth/logout",
        status_code=200,
    )
    return {"message": "Logged out successfully"}


@router.get("/me", response_model=UserRead)
def me(current_user: User = Depends(get_current_user)):
    return current_user
