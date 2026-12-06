from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.models import AuditEvent, User, UserSession
from app.core.rate_limit import get_client_ip, login_limiter
from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_user_session,
    get_current_user,
    hash_password,
    hash_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])
settings = get_settings()


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    access_token: str | None = None


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    login_limiter.check(f"reg:{get_client_ip(request)}")
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    raw_token, session = create_user_session(db, user)
    _set_auth_cookies(response, raw_token, session.csrf_token)
    db.add(AuditEvent(user_id=user.id, event_type="user_registered", ip_address=get_client_ip(request)))
    db.commit()
    return UserResponse(id=user.id, email=user.email, full_name=user.full_name, role=user.role, access_token=raw_token)


@router.post("/login", response_model=UserResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    login_limiter.check(f"login:{ip}")

    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        db.add(AuditEvent(event_type="login_failed", ip_address=ip, details={"email": payload.email.lower()}))
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    raw_token, session = create_user_session(db, user)
    _set_auth_cookies(response, raw_token, session.csrf_token)
    db.add(AuditEvent(user_id=user.id, event_type="login_success", ip_address=ip))
    db.commit()
    return UserResponse(id=user.id, email=user.email, full_name=user.full_name, role=user.role, access_token=raw_token)


@router.post("/demo", response_model=UserResponse)
def demo_login(request: Request, response: Response, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    login_limiter.check(f"demo:{ip}")
    demo_email = "demo@scamshield.example"
    user = db.query(User).filter(User.email == demo_email).first()
    if not user:
        import secrets

        user = User(
            email=demo_email,
            full_name="Demo Analyst",
            password_hash=hash_password(secrets.token_urlsafe(24)),
            role="user",
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    raw_token, session = create_user_session(db, user)
    _set_auth_cookies(response, raw_token, session.csrf_token)
    db.add(AuditEvent(user_id=user.id, event_type="demo_login", ip_address=ip))
    db.commit()
    return UserResponse(id=user.id, email=user.email, full_name=user.full_name, role=user.role, access_token=raw_token)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    raw_token = session_cookie
    if not raw_token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header.split(" ", 1)[1].strip()
    if raw_token:
        token_hash = hash_token(raw_token)
        session = db.query(UserSession).filter(UserSession.token_hash == token_hash).first()
        if session:
            session.revoked = True
            db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, httponly=True, secure=settings.COOKIE_SECURE, samesite=settings.COOKIE_SAMESITE)
    response.delete_cookie(CSRF_COOKIE_NAME, httponly=False, secure=settings.COOKIE_SECURE, samesite=settings.COOKIE_SAMESITE)
    return {"status": "logged_out"}


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role,
    )


def _set_auth_cookies(response: Response, raw_token: str, csrf_token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.SESSION_EXPIRE_HOURS * 3600,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.SESSION_EXPIRE_HOURS * 3600,
    )
