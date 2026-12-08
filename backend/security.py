from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

import bcrypt
import jwt
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.models import Agent, AuditLog, User

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_secure_token(prefix: str = "dlp") -> str:
    return f"{prefix}_{secrets.token_urlsafe(24)}"


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "exp": now + timedelta(minutes=settings.JWT_EXPIRE_MINUTES),
        "iat": now,
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_bundle_digest_and_signature(
    bundle_payload: Dict[str, Any],
    secret: Optional[str] = None,
) -> tuple[str, str]:
    raw = canonical_json(bundle_payload).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    key = (secret or settings.BUNDLE_HMAC_SECRET).encode("utf-8")
    sig = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return digest, sig


def verify_bundle_signature(
    bundle_payload: Dict[str, Any],
    expected_sha256: str,
    expected_hmac: str,
    secret: Optional[str] = None,
) -> bool:
    digest, sig = compute_bundle_digest_and_signature(bundle_payload, secret=secret)
    return hmac.compare_digest(digest, expected_sha256) and hmac.compare_digest(sig, expected_hmac)


def get_current_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="未提供认证凭据，请先登录",
        )
    try:
        payload = jwt.decode(
            creds.credentials,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
        username = payload.get("sub")
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="登录令牌无效或已过期",
        )

    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户不存在或已禁用")
    return user


def require_roles(*allowed_roles: str) -> Callable:
    def _dep(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"权限不足，需要角色: {', '.join(allowed_roles)}",
            )
        return user

    return _dep


def authenticate_agent(
    x_agent_id: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Agent:
    if not x_agent_id or not x_agent_token:
        raise HTTPException(status_code=401, detail="缺少终端身份认证头 (X-Agent-Id / X-Agent-Token)")
    agent = db.query(Agent).filter(Agent.id == x_agent_id).first()
    if not agent or not hmac.compare_digest(agent.agent_token_hash, hash_token(x_agent_token)):
        raise HTTPException(status_code=401, detail="终端认证凭据无效")
    return agent


def record_audit(
    db: Session,
    operator: str,
    action_type: str,
    resource_type: str,
    resource_id: str = "",
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    log = AuditLog(
        operator=operator,
        action_type=action_type,
        resource_type=resource_type,
        resource_id=str(resource_id),
        detail=detail or {},
    )
    db.add(log)
