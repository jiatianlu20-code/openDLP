from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("DLP_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)


class Settings:
    APP_TITLE: str = os.getenv("DLP_APP_TITLE", "企业终端数据防泄密平台 (DLP)")
    APP_VERSION: str = "1.0.0-mvp"
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(DATA_DIR / 'dlp_server.db').as_posix()}",
    )
    JWT_SECRET: str = os.getenv("DLP_JWT_SECRET", "dlp-poc-jwt-secret-change-in-prod-2026")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = int(os.getenv("DLP_JWT_EXPIRE_MINUTES", "720"))
    BUNDLE_HMAC_SECRET: str = os.getenv(
        "DLP_BUNDLE_HMAC_SECRET", "dlp-bundle-hmac-signing-key-change-in-prod-2026"
    )
    AGENT_OFFLINE_SECONDS: int = int(os.getenv("DLP_AGENT_OFFLINE_SECONDS", "90"))
    FRONTEND_DIST_DIR: Path = Path(
        os.getenv("DLP_FRONTEND_DIST", str(BASE_DIR / "frontend" / "dist"))
    )


settings = Settings()
