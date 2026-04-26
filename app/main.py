import csv
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field


APP_NAME = "siem-secure-app-demo"
LOG_DIR = Path(os.getenv("SIEM_DEMO_LOG_DIR", "./logs/app"))
LOG_PATH = LOG_DIR / "security.log"
DB_PATH = Path(os.getenv("SIEM_DEMO_DB_PATH", "./demo.db"))
ENVIRONMENT = os.getenv("SIEM_DEMO_ENV", "local")

app = FastAPI(title="SIEM Secure Application Demo", version="0.1.0")
bearer = HTTPBearer(auto_error=False)
sessions: dict[str, dict[str, Any]] = {}

SQLI_PATTERN = re.compile(
    r"(\bor\b\s+\d+\s*=\s*\d+|\bunion\b|\bselect\b|--|/\*|\*/|;|\bdrop\b|\binsert\b|\bdelete\b)",
    re.IGNORECASE,
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class RoleChangeRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    role: str = Field(pattern="^(user|admin)$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "unknown"


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def password_hash(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return digest.hex()


def log_event(
    request: Request,
    event_type: str,
    outcome: str,
    severity: str,
    username: str | None = None,
    user_id: int | None = None,
    role: str | None = None,
    reason: str | None = None,
    **fields: Any,
) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    event: dict[str, Any] = {
        "timestamp": utc_now(),
        "app": APP_NAME,
        "environment": ENVIRONMENT,
        "demo_event_type": event_type,
        "outcome": outcome,
        "severity": severity,
        "request_id": request.headers.get("x-request-id", str(uuid.uuid4())),
        "src_ip": client_ip(request),
        "user_agent": request.headers.get("user-agent", "unknown"),
        "http_method": request.method,
        "path": request.url.path,
    }
    if username is not None:
        event["username"] = username
    if user_id is not None:
        event["user_id"] = user_id
    if role is not None:
        event["role"] = role
    if reason is not None:
        event["reason"] = reason
    event.update({key: value for key, value in fields.items() if value is not None})

    with LOG_PATH.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n")


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database() -> None:
    seed_users = [
        {"username": "alice", "password": "CorrectHorse2026!", "role": "user", "salt": "alice-salt"},
        {"username": "bob", "password": "BlueTeam2026!", "role": "user", "salt": "bob-salt"},
        {"username": "chris", "password": "Password123", "role": "user", "salt": "chris-salt"},
        {"username": "professor", "password": "Spring2026!", "role": "admin", "salt": "prof-salt"},
    ]
    seed_records = [
        ("alice", "SEC-410", "A", "Secure coding capstone"),
        ("alice", "SEC-430", "B+", "Threat modeling lab"),
        ("bob", "SEC-410", "A-", "Secure coding capstone"),
        ("bob", "SEC-450", "B", "Cloud security practicum"),
        ("chris", "SEC-410", "C+", "Secure coding capstone"),
        ("chris", "SEC-470", "B-", "Incident response practicum"),
        ("student07", "SEC-430", "A", "Threat modeling lab"),
        ("student08", "SEC-450", "B+", "Cloud security practicum"),
        ("student09", "SEC-470", "A-", "Incident response practicum"),
        ("student10", "SEC-420", "B", "Applied cryptography"),
        ("student11", "SEC-460", "A", "Malware analysis survey"),
        ("student12", "SEC-480", "B-", "Security operations"),
    ]

    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT UNIQUE NOT NULL,
              password_hash TEXT NOT NULL,
              salt TEXT NOT NULL,
              role TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS student_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              student_username TEXT NOT NULL,
              course_code TEXT NOT NULL,
              grade TEXT NOT NULL,
              note TEXT NOT NULL
            );
            """
        )
        for user in seed_users:
            conn.execute(
                """
                INSERT OR IGNORE INTO users (username, password_hash, salt, role)
                VALUES (?, ?, ?, ?)
                """,
                (
                    user["username"],
                    password_hash(user["password"], user["salt"]),
                    user["salt"],
                    user["role"],
                ),
            )
        existing_records = conn.execute("SELECT COUNT(*) AS count FROM student_records").fetchone()["count"]
        if existing_records == 0:
            conn.executemany(
                """
                INSERT INTO student_records (student_username, course_code, grade, note)
                VALUES (?, ?, ?, ?)
                """,
                seed_records,
            )


@app.on_event("startup")
def startup() -> None:
    initialize_database()


@app.middleware("http")
async def add_request_id(request: Request, call_next):
    request_id = request.headers.get("x-request-id", str(uuid.uuid4()))
    response = await call_next(request)
    response.headers["x-request-id"] = request_id
    return response


def find_user(username: str) -> sqlite3.Row | None:
    with connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict[str, Any]:
    if credentials is None:
        log_event(request, "auth.token_missing", "failure", "low", reason="missing_bearer_token")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")

    session = sessions.get(credentials.credentials)
    if session is None:
        log_event(
            request,
            "auth.token_invalid",
            "failure",
            "medium",
            reason="unknown_or_expired_token",
            session_id_hash=hash_secret(credentials.credentials),
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    return session


@app.get("/")
def root() -> dict[str, Any]:
    return {
        "name": APP_NAME,
        "purpose": "Local classroom SIEM demo target",
        "docs": ["/docs", "/health"],
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/login")
def login(payload: LoginRequest, request: Request) -> dict[str, Any]:
    user = find_user(payload.username)
    if user is None:
        log_event(
            request,
            "auth.login_failure",
            "failure",
            "medium",
            username=payload.username,
            reason="invalid_username",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    attempted_hash = password_hash(payload.password, user["salt"])
    if not hmac.compare_digest(attempted_hash, user["password_hash"]):
        log_event(
            request,
            "auth.login_failure",
            "failure",
            "medium",
            username=user["username"],
            user_id=user["id"],
            role=user["role"],
            reason="invalid_password",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = secrets.token_urlsafe(32)
    sessions[token] = {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "created_at": utc_now(),
        "login_ip": client_ip(request),
    }
    log_event(
        request,
        "auth.login_success",
        "success",
        "low",
        username=user["username"],
        user_id=user["id"],
        role=user["role"],
        session_id_hash=hash_secret(token),
    )
    return {"access_token": token, "token_type": "bearer", "role": user["role"]}


@app.get("/api/profile")
def profile(request: Request, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    log_event(
        request,
        "app.profile_view",
        "success",
        "informational",
        username=user["username"],
        user_id=user["user_id"],
        role=user["role"],
    )
    return {"username": user["username"], "role": user["role"], "login_ip": user["login_ip"]}


@app.get("/api/student-records")
def student_records(
    student_id: str,
    request: Request,
    user: dict[str, Any] = Depends(current_user),
) -> dict[str, Any]:
    if SQLI_PATTERN.search(student_id):
        log_event(
            request,
            "app.input.sqli_pattern",
            "suspicious",
            "high",
            username=user["username"],
            user_id=user["user_id"],
            role=user["role"],
            input_name="student_id",
            payload_sample=student_id[:120],
        )

    # Intentionally vulnerable for classroom use. Students should replace this
    # with a parameterized query during the remediation exercise.
    query = (
        "SELECT id, student_username, course_code, grade, note "
        f"FROM student_records WHERE id = {student_id}"
    )
    try:
        with connect() as conn:
            rows = conn.execute(query).fetchall()
    except sqlite3.Error as exc:
        log_event(
            request,
            "db.query_error",
            "failure",
            "medium",
            username=user["username"],
            user_id=user["user_id"],
            role=user["role"],
            reason=exc.__class__.__name__,
            query_shape="student_records_by_id",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid student_id") from exc

    records = [dict(row) for row in rows]
    log_event(
        request,
        "db.query",
        "success",
        "low",
        username=user["username"],
        user_id=user["user_id"],
        role=user["role"],
        query_shape="student_records_by_id",
        record_count=len(records),
    )
    if len(records) > 3:
        log_event(
            request,
            "data.bulk_record_access",
            "suspicious",
            "high",
            username=user["username"],
            user_id=user["user_id"],
            role=user["role"],
            record_count=len(records),
            reason="single_record_lookup_returned_many_rows",
        )
    return {"records": records}


@app.get("/api/export")
def export_records(
    scope: str,
    request: Request,
    user: dict[str, Any] = Depends(current_user),
) -> Response:
    if scope not in {"mine", "all"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid scope")

    # Intentionally broken authorization: non-admin users can request scope=all.
    authorization_gap = scope == "all" and user["role"] != "admin"
    with connect() as conn:
        if scope == "mine":
            rows = conn.execute(
                """
                SELECT id, student_username, course_code, grade, note
                FROM student_records
                WHERE student_username = ?
                """,
                (user["username"],),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, student_username, course_code, grade, note
                FROM student_records
                """
            ).fetchall()

    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["id", "student_username", "course_code", "grade", "note"])
    writer.writeheader()
    writer.writerows([dict(row) for row in rows])

    severity = "high" if authorization_gap or len(rows) > 10 else "low"
    log_event(
        request,
        "data.export",
        "success",
        severity,
        username=user["username"],
        user_id=user["user_id"],
        role=user["role"],
        scope=scope,
        record_count=len(rows),
        authorization_gap=authorization_gap,
    )
    return Response(content=output.getvalue(), media_type="text/csv")


@app.get("/api/admin/users")
def list_users(request: Request, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user["role"] != "admin":
        log_event(
            request,
            "authz.denied",
            "failure",
            "medium",
            username=user["username"],
            user_id=user["user_id"],
            role=user["role"],
            action="admin.users.list",
            reason="requires_admin_role",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")

    with connect() as conn:
        rows = conn.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    log_event(
        request,
        "admin.user_list",
        "success",
        "medium",
        username=user["username"],
        user_id=user["user_id"],
        role=user["role"],
        record_count=len(rows),
    )
    return {"users": [dict(row) for row in rows]}


@app.post("/api/admin/role-change")
def change_role(
    payload: RoleChangeRequest,
    request: Request,
    user: dict[str, Any] = Depends(current_user),
) -> dict[str, str]:
    if user["role"] != "admin":
        log_event(
            request,
            "authz.denied",
            "failure",
            "medium",
            username=user["username"],
            user_id=user["user_id"],
            role=user["role"],
            target_user=payload.username,
            requested_role=payload.role,
            action="admin.role_change",
            reason="requires_admin_role",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")

    with connect() as conn:
        result = conn.execute("UPDATE users SET role = ? WHERE username = ?", (payload.role, payload.username))
        if result.rowcount == 0:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown user")

    log_event(
        request,
        "admin.role_change",
        "success",
        "high",
        username=user["username"],
        user_id=user["user_id"],
        role=user["role"],
        target_user=payload.username,
        assigned_role=payload.role,
    )
    return {"status": "updated"}
