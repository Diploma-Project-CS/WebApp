import base64
import hashlib
import hmac
import io
import secrets
import sqlite3
import time
from contextlib import contextmanager

import pyotp
import qrcode
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.templating import Jinja2Templates

templates = Jinja2Templates(directory="templates")

app = FastAPI()
app.mount("/templates", StaticFiles(directory="templates"), name="templates")

SESSION_SECRET = b"e85280f6176af15221c5a94f249ad4bdcc4bd7cccf4fb8a1c17f193d5478a8a2"
SESSION_COOKIE = "session"
ISSUER_NAME = "SecureWeb MFA"
DB_PATH = "secure_dms.db"

# Active QR/secret and TOTP lifetime — 2 minutes (120 seconds)
TOTP_TTL_SECONDS = 120
SESSION_TTL_SECONDS = 3600

# Ephemeral storage for active 2-minute QR sessions:
# {username_lower: {"totp_secret": str, "created_at": float, "expires_at": float, "used": bool}}
users_mfa_db: dict[str, dict] = {}


# --- SQLite Helpers (secure_dms.db) ---


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                mfa_enabled INTEGER NOT NULL DEFAULT 1,
                mfa_secret TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                event TEXT NOT NULL,
                ip_address TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


init_db()


def log_audit(username: str, event: str, ip_address: str | None = None) -> None:
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_logs (username, event, ip_address) VALUES (?, ?, ?)",
            (username, event, ip_address or "unknown"),
        )


def get_audit_stats(username: str, limit: int = 20) -> tuple[int, list[sqlite3.Row]]:
    key = username.strip().lower()
    with get_db() as conn:
        total_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM audit_logs WHERE LOWER(username) = ?",
            (key,),
        ).fetchone()
        total_count = int(total_row["cnt"]) if total_row else 0
        rows = conn.execute(
            """
            SELECT event, ip_address, created_at
            FROM audit_logs
            WHERE LOWER(username) = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (key, limit),
        ).fetchall()
    return total_count, rows


# --- Password Hashing (Salted PBKDF2) ---


def hash_password(password: str, iterations: int = 100_000) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str, iterations: int = 100_000) -> bool:
    if "$" in stored_hash:
        try:
            salt, expected_digest = stored_hash.split("$", 1)
            digest = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations
            ).hex()
            return hmac.compare_digest(digest, expected_digest)
        except ValueError:
            return False

    demo_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), b"mfa_diploma_demo_salt", iterations
    ).hex()
    return hmac.compare_digest(demo_digest, stored_hash)


# --- User DB Operations ---


def get_user_by_username(username: str) -> sqlite3.Row | None:
    key = username.strip().lower()
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = ?", (key,)
        ).fetchone()


def create_user(username: str, password: str, role: str = "user") -> bool:
    key = username.strip().lower()
    pw_hash = hash_password(password)
    initial_secret = pyotp.random_base32(length=32)
    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, mfa_enabled, mfa_secret)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key, pw_hash, role, 1, initial_secret),
            )
        return True
    except sqlite3.IntegrityError:
        return False


# --- Models & Ephemeral 2-Min TOTP ---


class LoginPayload(BaseModel):
    email: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=4)
    otp_code: str = Field(pattern=r"^\d{6}$")


class RegisterPayload(BaseModel):
    email: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=4)


def cleanup_expired_entry(username: str) -> None:
    key = username.strip().lower()
    record = users_mfa_db.get(key)
    if record and (time.time() >= record["expires_at"] or record["used"]):
        users_mfa_db.pop(key, None)


def create_fresh_user_mfa(username: str) -> dict:
    """Creates a new 2-minute secret, removes any prior session, and updates mfa_secret in DB."""
    key = username.strip().lower()
    users_mfa_db.pop(key, None)
    now = time.time()
    secret = pyotp.random_base32(length=32)
    record = {
        "totp_secret": secret,
        "created_at": now,
        "expires_at": now + TOTP_TTL_SECONDS,
        "used": False,
    }
    users_mfa_db[key] = record

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET mfa_secret = ?, mfa_enabled = 1 WHERE LOWER(username) = ?",
            (secret, key),
        )
    return record


def verify_and_consume_totp(username: str, code: str) -> tuple[bool, str]:
    """
    Verifies the 6-digit code against the active 2-minute QR session.
    Deletes the session after expiration or successful verification so a fresh QR scan is required next time.
    """
    key = username.strip().lower()
    cleanup_expired_entry(key)
    record = users_mfa_db.get(key)
    if not record:
        return False, "QR code expired or not generated. Click 'Get QR Code' and scan a fresh QR."

    totp = pyotp.TOTP(record["totp_secret"], interval=TOTP_TTL_SECONDS)
    if not totp.verify(code, valid_window=1):
        return False, "Invalid verification code for the current QR scan."

    record["used"] = True
    users_mfa_db.pop(key, None)
    return True, ""


# --- Session Tokens ---


def create_session_token(username: str) -> str:
    nonce = secrets.token_hex(8)
    issued_at = int(time.time())
    raw_payload = f"{username}|{issued_at}|{nonce}".encode("utf-8")
    payload = base64.urlsafe_b64encode(raw_payload).decode("ascii")
    sig = hmac.new(SESSION_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str | None, max_age_seconds: int = SESSION_TTL_SECONDS) -> str | None:
    if not token or "." not in token:
        return None
    payload, sig = token.split(".", 1)
    expected_sig = hmac.new(SESSION_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        decoded = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
        username, issued_at_str, _nonce = decoded.rsplit("|", 2)
        issued_at = int(issued_at_str)
        if time.time() - issued_at > max_age_seconds:
            return None
        return username
    except Exception:
        return None


# --- Routes ---


@app.get("/")
async def root():
    return RedirectResponse(url="/login", status_code=302)


@app.get("/register")
async def register_page(request: Request) -> Response:
    return templates.TemplateResponse(
        request,
        "register.html",
        {
            "request": request,
            "page_title": "Register — SecureWeb MFA",
        },
    )


@app.post("/register")
async def register_post(request: Request) -> Response:
    content_type = request.headers.get("content-type", "")
    is_json = "application/json" in content_type
    data = await request.json() if is_json else await request.form()

    raw_user = (data.get("email") or data.get("username") or "").strip()
    raw_password = data.get("password") or ""
    confirm_password = data.get("confirm_password")

    if not is_json and confirm_password is not None and raw_password != confirm_password:
        return templates.TemplateResponse(
            request,
            "register.html",
            {
                "request": request,
                "page_title": "Register — SecureWeb MFA",
                "email": raw_user,
                "error": "Passwords do not match.",
            },
        )

    try:
        payload = RegisterPayload(email=raw_user, password=raw_password)
    except ValidationError:
        err_msg = "Username/email must be 3–50 characters and password at least 4 characters."
        if is_json:
            return JSONResponse({"ok": False, "error": err_msg}, status_code=400)
        return templates.TemplateResponse(
            request,
            "register.html",
            {
                "request": request,
                "page_title": "Register — SecureWeb MFA",
                "email": raw_user,
                "error": err_msg,
            },
        )

    if not create_user(payload.email, payload.password):
        err_msg = "An account with this username/email already exists."
        if is_json:
            return JSONResponse({"ok": False, "error": err_msg}, status_code=409)
        return templates.TemplateResponse(
            request,
            "register.html",
            {
                "request": request,
                "page_title": "Register — SecureWeb MFA",
                "email": raw_user,
                "error": err_msg,
            },
        )

    client_ip = request.client.host if request.client else None
    log_audit(payload.email.lower(), "USER_REGISTERED", client_ip)

    if is_json:
        return JSONResponse({"ok": True, "username": payload.email.lower()}, status_code=201)
    return RedirectResponse(url="/login?registered=1", status_code=302)


@app.get("/login")
async def login(request: Request) -> Response:
    users_mfa_db.clear()

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "request": request,
            "page_title": "Login — SecureWeb MFA",
            "show_otp": False,
            "registered": request.query_params.get("registered") == "1",
        },
    )


@app.post("/enroll-totp")
async def enroll_totp(request: Request) -> Response:
    data = await request.json()
    raw_user = (data.get("email") or data.get("username") or "").strip().lower()
    if not raw_user:
        return JSONResponse({"ok": False, "error": "Enter your username/email first."}, status_code=400)

    if not get_user_by_username(raw_user):
        return JSONResponse({"ok": False, "error": "User not found in secure_dms.db."}, status_code=404)

    record = create_fresh_user_mfa(raw_user)
    totp = pyotp.TOTP(record["totp_secret"], interval=TOTP_TTL_SECONDS)
    uri = totp.provisioning_uri(name=raw_user, issuer_name=ISSUER_NAME)
    remaining = max(1, int(record["expires_at"] - time.time()))

    return JSONResponse(
        {
            "ok": True,
            "email": raw_user,
            "secret": record["totp_secret"],
            "otpauth_uri": uri,
            "qr_url": f"/totp-qr?email={raw_user}",
            "expires_in": remaining,
        }
    )


@app.get("/totp-qr")
async def totp_qr(email: str) -> Response:
    clean_user = email.strip().lower()
    cleanup_expired_entry(clean_user)
    record = users_mfa_db.get(clean_user)
    if not record:
        return Response(status_code=410)

    uri = pyotp.TOTP(record["totp_secret"], interval=TOTP_TTL_SECONDS).provisioning_uri(
        name=clean_user, issuer_name=ISSUER_NAME
    )
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")


@app.post("/login")
async def login_post(request: Request) -> Response:
    form_data = await request.form()
    raw_user = (form_data.get("email") or form_data.get("username") or "").strip()
    raw_password = form_data.get("password") or ""
    raw_otp = (form_data.get("otp_code") or "").strip()
    client_ip = request.client.host if request.client else None

    if not raw_otp:
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "request": request,
                "page_title": "Login — SecureWeb MFA",
                "email": raw_user,
                "show_otp": True,
                "error": "Get a QR code, scan it, and enter the 6-digit code.",
            },
        )

    try:
        payload = LoginPayload(email=raw_user, password=raw_password, otp_code=raw_otp)
    except ValidationError:
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "request": request,
                "page_title": "Login — SecureWeb MFA",
                "email": raw_user,
                "show_otp": True,
                "error": "Invalid input format. Check username/email, password, and 6-digit code.",
            },
        )

    user_row = get_user_by_username(payload.email)
    if not user_row or not verify_password(payload.password, user_row["password_hash"]):
        log_audit(payload.email.lower(), "LOGIN_FAILED_BAD_PASSWORD", client_ip)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "request": request,
                "page_title": "Login — SecureWeb MFA",
                "email": payload.email,
                "show_otp": True,
                "error": "Invalid username or password.",
            },
        )

    ok, err_msg = verify_and_consume_totp(payload.email, payload.otp_code)
    if not ok:
        log_audit(user_row["username"], "LOGIN_FAILED_MFA", client_ip)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "request": request,
                "page_title": "Login — SecureWeb MFA",
                "email": payload.email,
                "show_otp": True,
                "error": err_msg,
            },
        )

    log_audit(user_row["username"], "LOGIN_SUCCESS", client_ip)
    is_https = request.url.scheme == "https"
    response = RedirectResponse(url="/dashboard", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=create_session_token(user_row["username"]),
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=SESSION_TTL_SECONDS,
    )
    return response


@app.get("/dashboard")
async def dashboard(request: Request) -> Response:
    username = verify_session_token(request.cookies.get(SESSION_COOKIE))
    if not username:
        return RedirectResponse(url="/login", status_code=302)

    user_row = get_user_by_username(username)
    if not user_row:
        response = RedirectResponse(url="/login", status_code=302)
        response.delete_cookie(SESSION_COOKIE)
        return response

    total_count, logs = get_audit_stats(user_row["username"], limit=20)

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "request": request,
            "page_title": "Dashboard — SecureWeb MFA",
            "username": user_row["username"],
            "role": user_row["role"],
            "mfa_enabled": bool(user_row["mfa_enabled"]),
            "mfa_status": "Verified (2-Min QR TOTP)",
            "qr_ttl_seconds": TOTP_TTL_SECONDS,
            "session_ttl_minutes": SESSION_TTL_SECONDS // 60,
            "total_events_count": total_count,
            "audit_logs": logs,
        },
    )


@app.get("/dashboard/events")
async def dashboard_events(request: Request) -> Response:
    username = verify_session_token(request.cookies.get(SESSION_COOKIE))
    if not username:
        return JSONResponse({"authenticated": False}, status_code=401)

    user_row = get_user_by_username(username)
    if not user_row:
        return JSONResponse({"authenticated": False}, status_code=401)

    total_count, logs = get_audit_stats(user_row["username"], limit=20)
    return JSONResponse(
        {
            "authenticated": True,
            "total_count": total_count,
            "events": [
                {
                    "event": row["event"],
                    "ip_address": row["ip_address"] or "unknown",
                    "created_at": str(row["created_at"]),
                }
                for row in logs
            ],
        }
    )


@app.get("/me")
async def me(request: Request) -> Response:
    """Checks cookie validity and user record in secure_dms.db."""
    raw_cookie = request.cookies.get(SESSION_COOKIE)
    username = verify_session_token(raw_cookie)
    if not username:
        return JSONResponse({"authenticated": False, "cookie_present": bool(raw_cookie)}, status_code=401)

    user_row = get_user_by_username(username)
    if not user_row:
        return JSONResponse({"authenticated": False, "error": "User missing from DB"}, status_code=401)

    return JSONResponse(
        {
            "authenticated": True,
            "user_id": user_row["id"],
            "username": user_row["username"],
            "role": user_row["role"],
            "mfa_enabled": bool(user_row["mfa_enabled"]),
        }
    )


@app.get("/logout")
async def logout(request: Request) -> Response:
    username = verify_session_token(request.cookies.get(SESSION_COOKIE))
    if username:
        users_mfa_db.pop(username.strip().lower(), None)
        client_ip = request.client.host if request.client else None
        log_audit(username, "LOGOUT", client_ip)
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie(SESSION_COOKIE)
    return response