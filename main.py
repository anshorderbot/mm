from fastapi import FastAPI, HTTPException, Depends, Request, Form, status, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field as PydanticField
from sqlmodel import Field, Session, SQLModel, create_engine, select
from sqlalchemy import func
from datetime import datetime, timedelta, timezone
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import jwt
import os
import io
import csv
import json
import re
import time
import threading
import hashlib
import uvicorn
import bcrypt
import uuid
from pathlib import Path
from html import escape as html_escape

# --- Configuration ---
SECRET_KEY = os.getenv("SECRET_KEY", "your-super-secret-key-change-this")
ALGORITHM = "HS256"
PUBLIC_URL = os.getenv("PUBLIC_URL", "https://mm-production-d4739aa7.up.railway.app").rstrip("/")

# Session considered "active" if last ping within this window.
# Client pings every 20s -> 90s = 2 missed pings allowed before stale.
SESSION_ACTIVE_WINDOW_SECONDS = 90

# Total-sent reporting: each user is asked at most once per 10 minutes,
# and the server asks only ONE user at a time (one active report lease).
REPORT_INTERVAL_SECONDS = 600
REPORT_LEASE_SECONDS = 45

# --- Admin Credentials ---
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
ADMIN_SECRET_KEY = os.getenv("ADMIN_SECRET_KEY", "my-super-secret-admin-cookie-key-123")

# --- Database Setup ---
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = os.getenv("GHOST_DB_PATH", str(BASE_DIR / "database.db"))
sqlite_url = f"sqlite:///{DB_PATH}"
engine = create_engine(sqlite_url, connect_args={"check_same_thread": False, "timeout": 30})

EMAIL_RE = re.compile(r'[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+')

DEFAULT_SETTING = {
    "subject": "",
    "body": "",
    "html": "",
    "sender_name": "",
    "mode": "mode1",
    "custom_att_name": "attachment",
    "export_format": ".pdf",
    "image_format": ".png",
    "other_format": ".md",
    "delivery_mode": "attachment",
    "reply_to": False,
    "reply_email": "",
    "unsubscribe": False,
    "html_mode": True,
    "skip_sent": True,
    "limit_reach": True,
    "change_names": False,
    "change_after": 1,
    "delay": 2,
    "workers": 3,
    "send_method": "json",
}


def create_db_and_tables():
    SQLModel.metadata.create_all(engine)


def migrate_db():
    """Add newly introduced columns to an existing database.db safely."""
    with engine.begin() as conn:
        try:
            conn.exec_driver_sql("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(user)")}
        additions = {
            "setting_id": "INTEGER",
            "refresh_pending": "BOOLEAN DEFAULT 0",
            "total_sent": "INTEGER DEFAULT 0",
            "last_report_at": "DATETIME",
        }
        for col, typ in additions.items():
            if col not in cols:
                conn.exec_driver_sql(f"ALTER TABLE user ADD COLUMN {col} {typ}")

        lead_cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(lead)")}
        if lead_cols:
            lead_additions = {
                "sent": "BOOLEAN DEFAULT 0",
                "sent_at": "DATETIME",
            }
            for col, typ in lead_additions.items():
                if col not in lead_cols:
                    conn.exec_driver_sql(f"ALTER TABLE lead ADD COLUMN {col} {typ}")
            # Legacy rows get NULL from ALTER TABLE; treat them as unsent.
            conn.exec_driver_sql("UPDATE lead SET sent = 0 WHERE sent IS NULL")
        conn.exec_driver_sql("UPDATE user SET total_sent = 0 WHERE total_sent IS NULL")
        conn.exec_driver_sql("UPDATE user SET refresh_pending = 0 WHERE refresh_pending IS NULL")


def utcnow():
    return datetime.now(timezone.utc)


def _as_utc(dt):
    """SQLite strips tzinfo — re-attach UTC for safe arithmetic."""
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def one_line(value):
    return re.sub(r'[\r\n]+', ' ', str(value or '')).strip()


def parse_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def parse_int(value, default, lo, hi):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def normalize_setting(raw):
    raw = raw if isinstance(raw, dict) else {}
    cfg = dict(DEFAULT_SETTING)

    for key in ("subject", "body", "html", "sender_name", "custom_att_name",
                "image_format", "other_format", "reply_email"):
        if key in raw and raw[key] is not None:
            cfg[key] = str(raw[key])
    cfg["subject"] = one_line(cfg["subject"])
    cfg["sender_name"] = one_line(cfg["sender_name"])
    cfg["custom_att_name"] = one_line(cfg["custom_att_name"]) or "attachment"
    cfg["reply_email"] = one_line(cfg["reply_email"])
    cfg["image_format"] = one_line(cfg["image_format"]) or ".png"
    if not cfg["image_format"].startswith("."):
        cfg["image_format"] = "." + cfg["image_format"]
    cfg["other_format"] = one_line(cfg["other_format"]) or ".md"
    if not cfg["other_format"].startswith("."):
        cfg["other_format"] = "." + cfg["other_format"]

    mode = str(raw.get("mode") or cfg["mode"]).strip().lower()
    cfg["mode"] = mode if mode in ("mode1", "mode2", "mode3", "mode4", "mode5") else "mode1"

    exp = str(raw.get("export_format") or cfg["export_format"]).strip()
    if exp not in (".pdf", "Image", "Image → PDF", "Other"):
        exp = ".pdf"
    cfg["export_format"] = exp

    delivery = str(raw.get("delivery_mode") or cfg["delivery_mode"]).strip().lower()
    cfg["delivery_mode"] = delivery if delivery in ("attachment", "template") else "attachment"

    send_method = str(raw.get("send_method") or cfg["send_method"]).strip().lower()
    cfg["send_method"] = send_method if send_method in ("json", "smtp") else "json"

    cfg["reply_to"] = parse_bool(raw.get("reply_to"), cfg["reply_to"])
    cfg["unsubscribe"] = parse_bool(raw.get("unsubscribe"), cfg["unsubscribe"])
    cfg["html_mode"] = parse_bool(raw.get("html_mode"), cfg["html_mode"])
    cfg["skip_sent"] = parse_bool(raw.get("skip_sent"), cfg["skip_sent"])
    cfg["limit_reach"] = parse_bool(raw.get("limit_reach"), cfg["limit_reach"])
    cfg["change_names"] = parse_bool(raw.get("change_names"), cfg["change_names"])

    cfg["change_after"] = parse_int(raw.get("change_after"), cfg["change_after"], 1, 999)
    cfg["delay"] = parse_int(raw.get("delay"), cfg["delay"], 0, 60)
    cfg["workers"] = parse_int(raw.get("workers"), cfg["workers"], 1, 5)
    return cfg


# --- Models ---
class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    hashed_password: str
    plain_password: str = Field(default="")
    valid_until: datetime
    is_active: bool = Field(default=True)
    session_token: str | None = Field(default=None, nullable=True)
    last_active: datetime | None = Field(default=None, nullable=True)
    setting_id: int | None = Field(default=None, nullable=True)
    refresh_pending: bool = Field(default=False)
    total_sent: int = Field(default=0)
    last_report_at: datetime | None = Field(default=None, nullable=True)


class Setting(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)
    config: str = Field(default="{}")
    updated_at: datetime = Field(default_factory=utcnow)


class Lead(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(index=True)
    name: str = Field(default="")
    company: str = Field(default="")
    owner: str | None = Field(default=None, index=True, nullable=True)
    uploaded_at: datetime = Field(default_factory=utcnow)
    sent: bool = Field(default=False)
    sent_at: datetime | None = Field(default=None, nullable=True)


class Token(BaseModel):
    access_token: str
    session_token: str
    token_type: str


class PingRequest(BaseModel):
    username: str
    token: str


class BootRequest(BaseModel):
    username: str
    token: str


class ReportRequest(BaseModel):
    username: str
    token: str
    total_sent: int = 0
    sent_emails: list[str] = PydanticField(default_factory=list)


# --- Security Helpers ---
def verify_password(plain_password, hashed_password):
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False


def get_password_hash(password):
    return bcrypt.hashpw(password.encode('utf-8')[:72], bcrypt.gensalt()).decode('utf-8')


def create_access_token(data: dict):
    to_encode = data.copy()
    to_encode.update({"exp": datetime.now(timezone.utc) + timedelta(days=7)})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_session():
    with Session(engine) as session:
        yield session


# --- Admin Auth Helpers ---
serializer = URLSafeTimedSerializer(ADMIN_SECRET_KEY)


def verify_admin_cookie(request: Request):
    cookie = request.cookies.get("admin_session")
    if not cookie:
        return False
    try:
        return serializer.loads(cookie, max_age=86400).get("admin") == ADMIN_USERNAME
    except Exception:
        return False


def free_user_leads(session: Session, username: str):
    leads = session.exec(select(Lead).where(Lead.owner == username)).all()
    for lead in leads:
        lead.owner = None
        lead.sent = False
        lead.sent_at = None
        session.add(lead)


def delete_expired_users(session: Session):
    now = utcnow()
    users = session.exec(select(User)).all()
    for user in users:
        valid = _as_utc(user.valid_until)
        if valid and valid < now:
            free_user_leads(session, user.username)
            session.delete(user)
    session.commit()


def _parse_setting(setting: Setting | None):
    if not setting:
        return None
    try:
        raw = json.loads(setting.config or "{}")
    except Exception:
        raw = {}
    return normalize_setting(raw)


def _setting_config(setting: Setting):
    try:
        raw = json.loads(setting.config or "{}")
    except Exception:
        raw = {}
    return normalize_setting(raw)


def _client_user(session: Session, username: str, token: str) -> User:
    user = session.exec(select(User).where(User.username == username)).first()
    if not user or user.session_token != token:
        raise HTTPException(status_code=401, detail="Session invalid or logged out by admin")
    if _as_utc(user.valid_until) < utcnow():
        free_user_leads(session, user.username)
        session.delete(user)
        session.commit()
        raise HTTPException(status_code=401, detail="License expired")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")
    return user


def _is_managed_user(session: Session, user: User) -> bool:
    if user.setting_id is not None:
        return True
    lead = session.exec(select(Lead.id).where(Lead.owner == user.username).limit(1)).first()
    return lead is not None


# --- Report scheduler state (one user at a time) ---
REPORT_LOCK = threading.Lock()
REPORT_STATE = {"active_user": None, "active_until": 0.0}


def _maybe_schedule_report(session: Session, user: User) -> bool:
    """Return True if this user should POST /client/report right now."""
    with REPORT_LOCK:
        now_ts = time.time()
        active_user = REPORT_STATE["active_user"]
        active_until = REPORT_STATE["active_until"]
        if active_user and active_until > now_ts:
            if active_user == user.username:
                return True
            return False
        if active_user:
            REPORT_STATE["active_user"] = None
            REPORT_STATE["active_until"] = 0.0
        # Every PC reports its Total send (managed and normal users alike).
        # Normal users send an empty sent_emails queue, so only the counter is
        # updated for them; managed users also mark leads as sent.
        last_report = _as_utc(user.last_report_at)
        if last_report and (utcnow() - last_report).total_seconds() < REPORT_INTERVAL_SECONDS:
            return False
        REPORT_STATE["active_user"] = user.username
        REPORT_STATE["active_until"] = now_ts + REPORT_LEASE_SECONDS
        return True


def _clear_report_lease(username: str):
    with REPORT_LOCK:
        if REPORT_STATE.get("active_user") == username:
            REPORT_STATE["active_user"] = None
            REPORT_STATE["active_until"] = 0.0


# --- Data upload parsing (txt / csv / xlsx) ---
def parse_upload_rows(filename: str, raw: bytes):
    name = (filename or "").lower()
    rows = []
    if name.endswith(".txt"):
        text = raw.decode("utf-8-sig", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = [x.strip() for x in re.split(r'[,;\t]', line)]
            rows.append({
                "email": parts[0] if parts else "",
                "name": parts[1] if len(parts) > 1 else "",
                "company": parts[2] if len(parts) > 2 else "",
            })
    elif name.endswith(".csv"):
        text = raw.decode("utf-8-sig", errors="replace")
        try:
            delim = csv.Sniffer().sniff(text[:4096], delimiters=",;\t").delimiter
        except csv.Error:
            delim = ","
        reader = csv.DictReader(io.StringIO(text), delimiter=delim)
        for r in reader:
            d = {str(k or "").strip().lower(): str(v or "").strip() for k, v in r.items()}
            email = d.get("email") or d.get("e-mail") or d.get("email address") or ""
            rows.append({
                "email": email,
                "name": d.get("name") or d.get("first name") or "",
                "company": d.get("company") or "",
            })
        if not rows and text.strip():
            for line in text.splitlines():
                parts = [x.strip() for x in re.split(r'[,;\t]', line.strip())]
                if parts:
                    rows.append({"email": parts[0], "name": parts[1] if len(parts) > 1 else "",
                                 "company": parts[2] if len(parts) > 2 else ""})
    elif name.endswith((".xlsx", ".xlsm")):
        try:
            from openpyxl import load_workbook
        except ImportError as exc:
            raise ValueError("Excel upload needs openpyxl. Install: pip install openpyxl") from exc
        wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        try:
            data = list(wb.active.values)
        finally:
            wb.close()
        if not data:
            raise ValueError("Selected file is empty.")
        headers = [str(x or "").strip().lower() for x in data[0]]
        for r in data[1:]:
            d = {h: str(v or "").strip() for h, v in zip(headers, r)}
            rows.append({
                "email": d.get("email") or d.get("e-mail") or d.get("email address") or "",
                "name": d.get("name") or d.get("first name") or "",
                "company": d.get("company") or "",
            })
    else:
        raise ValueError("Supported formats: .txt, .csv, .xlsx, .xlsm")
    return rows


# --- App ---
app = FastAPI()


@app.on_event("startup")
def on_startup():
    create_db_and_tables()
    migrate_db()


# --- Client API Endpoints ---
@app.post("/login", response_model=Token)
def login(username: str, password: str, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == username)).first()
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    now = utcnow()
    if _as_utc(user.valid_until) < now:
        free_user_leads(session, user.username)
        session.delete(user)
        session.commit()
        raise HTTPException(status_code=403, detail="License expired. User deleted.")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")

    # If user has a live session that was active recently -> reject new login.
    if user.session_token:
        last_active = _as_utc(user.last_active)
        if last_active and (now - last_active).total_seconds() < SESSION_ACTIVE_WINDOW_SECONDS:
            raise HTTPException(
                status_code=409,
                detail="Already logged in on another device. Please logout there first, "
                       "or wait ~90s for that session to expire."
            )
        # Session is stale -> safe to overwrite

    new_token = str(uuid.uuid4())
    user.session_token = new_token
    user.last_active = now
    session.add(user)
    session.commit()

    access_token = create_access_token(data={"sub": user.username, "session": new_token})
    return {"access_token": access_token, "session_token": new_token, "token_type": "bearer"}


@app.post("/ping")
def ping(req: PingRequest, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == req.username)).first()
    if not user or user.session_token != req.token:
        raise HTTPException(status_code=401, detail="Session invalid or logged out by admin")

    now = utcnow()
    if _as_utc(user.valid_until) < now:
        free_user_leads(session, user.username)
        session.delete(user)
        session.commit()
        raise HTTPException(status_code=401, detail="License expired")

    # Expire session if idle too long (defensive — client should ping faster)
    last_active = _as_utc(user.last_active)
    if last_active and (now - last_active).total_seconds() > SESSION_ACTIVE_WINDOW_SECONDS * 2:
        user.session_token = None
        user.last_active = None
        session.add(user)
        session.commit()
        raise HTTPException(status_code=401, detail="Session expired due to inactivity")

    user.last_active = now
    session.add(user)
    session.commit()

    report_due = _maybe_schedule_report(session, user)
    return {
        "status": "ok",
        "refresh_pending": bool(user.refresh_pending),
        "report_due": bool(report_due),
        "total_sent": int(user.total_sent or 0),
    }


@app.post("/client/bootstrap")
def client_bootstrap(req: BootRequest, session: Session = Depends(get_session)):
    user = _client_user(session, req.username, req.token)
    user.last_active = utcnow()
    user.refresh_pending = False
    session.add(user)
    session.commit()

    setting = session.get(Setting, user.setting_id) if user.setting_id else None
    config = _parse_setting(setting)
    leads = session.exec(select(Lead).where(Lead.owner == user.username).order_by(Lead.id)).all()
    pending = [lead for lead in leads if not bool(lead.sent)]
    data = [{"email": lead.email, "name": lead.name, "company": lead.company} for lead in pending]
    managed = bool(setting is not None or leads)
    return {
        "status": "ok",
        "username": user.username,
        "managed": managed,
        "setting": config,
        "setting_name": setting.name if setting else None,
        "data": data,
        "data_assigned": len(leads),
        "data_remaining": len(pending),
        "total_sent": int(user.total_sent or 0),
    }


@app.post("/client/report")
def client_report(req: ReportRequest, session: Session = Depends(get_session)):
    user = _client_user(session, req.username, req.token)
    total = max(0, int(req.total_sent or 0))
    if total >= int(user.total_sent or 0):
        user.total_sent = total

    now = utcnow()
    reported = {one_line(e).lower() for e in (req.sent_emails or []) if "@" in str(e)}
    marked = 0
    if reported:
        owned_unsent = session.exec(
            select(Lead).where(Lead.owner == user.username, Lead.sent.is_(False))
        ).all()
        for lead in owned_unsent:
            if lead.email.lower() in reported:
                lead.sent = True
                lead.sent_at = now
                session.add(lead)
                marked += 1

    user.last_report_at = now
    session.add(user)
    session.commit()
    _clear_report_lease(user.username)
    return {"status": "ok", "total_sent": int(user.total_sent or 0), "leads_marked": marked}


@app.post("/logout")
def client_logout(req: PingRequest, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == req.username)).first()
    if user and user.session_token == req.token:
        user.session_token = None
        user.last_active = None
        session.add(user)
        session.commit()
        _clear_report_lease(user.username)
    return {"status": "logged_out"}


@app.get("/health")
def health():
    return {"status": "ok"}


# --- Admin Routes ---
@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    if not verify_admin_cookie(request):
        return RedirectResponse(url="/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(url="/admin/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request, error: str = None):
    error_html = f'<div class="message error" style="display:block;">{html_escape(error)}</div>' if error else ''
    return f"""
    <!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Admin Login</title>
    <style>body{{font-family:'Segoe UI',sans-serif;background:#12141a;color:#eef0f4;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}}.login-box{{background:#1a1d27;padding:40px;border-radius:12px;box-shadow:0 4px 15px rgba(0,0,0,.5);border:1px solid #343a4a;width:300px;text-align:center}}h2{{color:#f5a524;margin-bottom:20px}}input{{width:100%;padding:10px;margin-bottom:15px;border-radius:6px;border:1px solid #343a4a;background:#242836;color:#eef0f4;box-sizing:border-box;outline:none}}input:focus{{border-color:#f5a524}}button{{width:100%;padding:10px;border:none;border-radius:6px;background:#f5a524;color:#1a1208;font-weight:bold;cursor:pointer}}button:hover{{background:#ffb84d}}.message{{padding:10px;margin-bottom:15px;border-radius:6px;font-size:14px}}.error{{background:#f07167;color:#fff}}</style></head>
    <body><div class="login-box"><h2>👻 Admin Login</h2>{error_html}<form action="/admin/login" method="POST"><input type="text" name="username" placeholder="Admin Username" required><input type="password" name="password" placeholder="Admin Password" required><button type="submit">Login</button></form></div></body></html>
    """


@app.post("/admin/login")
def admin_login(username: str = Form(...), password: str = Form(...)):
    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        response = RedirectResponse(url="/admin/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(key="admin_session", value=serializer.dumps({"admin": username}), httponly=True, max_age=86400)
        return response
    return RedirectResponse(url="/admin/login?error=Invalid+credentials", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/admin/logout")
def admin_logout():
    response = RedirectResponse(url="/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie("admin_session")
    return response


# Admin dashboard template (uses @@TOKENS@@ so CSS/JS braces stay untouched)
DASHBOARD_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Dashboard - Ghost Mailer</title>
<style>
    * { box-sizing: border-box; }
    body { font-family: 'Segoe UI', sans-serif; background-color: #12141a; color: #eef0f4; margin: 0; padding: 18px; }
    .container { max-width: 1350px; margin: auto; background-color: #1a1d27; padding: 24px; border-radius: 12px; box-shadow: 0 4px 15px rgba(0,0,0,0.5); border: 1px solid #343a4a; }
    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; border-bottom: 2px solid #343a4a; padding-bottom: 12px; gap: 12px; flex-wrap: wrap; }
    h1 { color: #f5a524; margin: 0; font-size: 24px; }
    h2 { color: #f5a524; margin-top: 0; font-size: 17px; }
    h3 { color: #f5a524; margin: 0 0 8px 0; font-size: 15px; }
    .muted { color: #8b93a7; font-size: 12px; }
    .btn { padding: 9px 16px; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; text-decoration: none; display: inline-block; transition: 0.15s; font-size: 13px; }
    .btn:hover { opacity: .9; }
    .btn-logout { background-color: #f07167; color: white; }
    .btn-primary { background-color: #f5a524; color: #1a1208; }
    .btn-outline { background-color: transparent; color: #2dd4bf; border: 1px solid #2dd4bf; }
    .btn-sm { padding: 5px 9px; font-size: 12px; border-radius: 5px; }
    .btn-delete { background-color: transparent; color: #f07167; border: 1px solid #f07167; padding: 7px 13px; font-size: 12px; border-radius: 6px; cursor: pointer; font-weight: bold; }
    .btn-danger-outline { background-color: transparent; color: #f07167; border: 1px solid #f07167; }
    .btn-force-logout { background-color: transparent; color: #f5a524; border: 1px solid #f5a524; padding: 5px 9px; font-size: 12px; border-radius: 5px; cursor: pointer; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .stat { background-color: #242836; border: 1px solid #343a4a; border-radius: 9px; padding: 14px 16px; }
    .stat-label { color: #8b93a7; font-size: 11px; text-transform: uppercase; letter-spacing: .5px; margin-bottom: 6px; }
    .stat-value { color: #f5a524; font-size: 23px; font-weight: bold; }
    .stat-value.teal { color: #2dd4bf; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
    @media (max-width: 950px) { .grid { grid-template-columns: 1fr; } }
    .box { background-color: #242836; padding: 16px; border-radius: 8px; border: 1px solid #343a4a; margin-bottom: 16px; }
    input[type="text"], input[type="password"], input[type="number"], select, textarea {
        width: 100%; padding: 9px; margin-bottom: 10px; border-radius: 6px; border: 1px solid #343a4a;
        background-color: #1a1d27; color: #eef0f4; outline: none; font-family: inherit; font-size: 13px;
    }
    input:focus, select:focus, textarea:focus { border-color: #f5a524; }
    textarea { resize: vertical; }
    .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .form-row-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; }
    .checks { display: flex; flex-wrap: wrap; gap: 12px; margin: 4px 0 12px 0; }
    .checks label { display: flex; align-items: center; gap: 5px; font-size: 13px; color: #eef0f4; cursor: pointer; }
    .checks input { width: auto; margin: 0; }
    .field-label { font-size: 11px; color: #8b93a7; text-transform: uppercase; display: block; margin-bottom: 3px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td { padding: 9px 8px; text-align: left; border-bottom: 1px solid #343a4a; font-size: 13px; vertical-align: middle; }
    th { color: #8b93a7; font-size: 11px; text-transform: uppercase; white-space: nowrap; }
    tr:hover { background-color: #2a2e3d; }
    .table-wrap { overflow-x: auto; }
    .pw { color: #f5a524; font-family: monospace; }
    .mini-select { padding: 5px; margin: 0; font-size: 12px; min-width: 130px; }
    .actions { white-space: nowrap; display: flex; gap: 5px; flex-wrap: wrap; }
    .result-box { display: none; background: linear-gradient(135deg, #1a1d27, #242836); border: 1px solid #f5a524; border-radius: 8px; padding: 18px; margin-bottom: 16px; position: relative; }
    .result-text { background-color: #0e1016; padding: 12px; border-radius: 6px; color: #eef0f4; font-family: monospace; white-space: pre-wrap; font-size: 13px; max-height: 180px; overflow-y: auto; }
    .btn-copy { position: absolute; top: 14px; right: 14px; background-color: #2dd4bf; color: #000; padding: 7px 13px; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; }
    .message { text-align: center; padding: 10px; margin-bottom: 14px; border-radius: 6px; display: none; position: sticky; top: 6px; z-index: 99; }
    .success { background-color: #2dd4bf; color: #000; }
    .error { background-color: #f07167; color: #fff; }
    .section-title { display: flex; justify-content: space-between; align-items: center; margin-top: 22px; gap: 10px; flex-wrap: wrap; }
    .inline-form { display: flex; gap: 8px; align-items: flex-start; flex-wrap: wrap; }
    .inline-form input, .inline-form select { margin-bottom: 0; }
    .inline-form select { min-width: 150px; }
    .inline-form input[type="number"] { width: 110px; }
    .setting-list td { padding: 8px; }
    .hint { color: #8b93a7; font-size: 12px; margin: 4px 0 10px 0; }
    .pill { padding: 2px 8px; border-radius: 12px; background: #1a1d27; border: 1px solid #343a4a; font-size: 11px; color: #8b93a7; }
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <h1>👻 Ghost Mailer Admin</h1>
            <div class="muted">Dashboard, data pool, settings &amp; live user control</div>
        </div>
        <a href="/admin/logout" class="btn btn-logout">Logout</a>
    </div>

    <div id="message" class="message"></div>
    <div id="resultBox" class="result-box">
        <h3>🎉 Generated Users</h3>
        <button class="btn-copy" onclick="copyResults()">Copy to Clipboard</button>
        <div id="resultText" class="result-text"></div>
    </div>

    <div class="stats">
        <div class="stat"><div class="stat-label">Total Users</div><div class="stat-value" id="statUsers">@@STAT_TOTAL_USERS@@</div></div>
        <div class="stat"><div class="stat-label">Logged In Now</div><div class="stat-value teal">@@STAT_ONLINE@@</div></div>
        <div class="stat"><div class="stat-label">Total Sent (Reported)</div><div class="stat-value">@@STAT_TOTAL_SENT@@</div></div>
        <div class="stat"><div class="stat-label">Total Uploaded Data</div><div class="stat-value">@@STAT_TOTAL_LEADS@@</div></div>
        <div class="stat"><div class="stat-label">Pool Remaining (Unassigned)</div><div class="stat-value teal">@@STAT_UNASSIGNED@@</div></div>
        <div class="stat"><div class="stat-label">Assigned Data Left</div><div class="stat-value teal">@@STAT_ASSIGNED_LEFT@@</div></div>
        <div class="stat"><div class="stat-label">Settings</div><div class="stat-value">@@STAT_SETTINGS@@</div></div>
    </div>

    <div class="grid">
        <div class="box">
            <h2>Create Single User</h2>
            <form id="createSingleForm">
                <input type="text" id="s_username" placeholder="Username" required>
                <input type="text" id="s_password" placeholder="Password" required>
                <input type="number" id="s_days" placeholder="Validity (Days)" required>
                <button type="submit" class="btn btn-primary" style="width:100%;">Create User</button>
            </form>
        </div>
        <div class="box">
            <h2>Batch Generator</h2>
            <form id="createBatchForm">
                <input type="text" id="b_username" placeholder="Base Username (e.g. ghost)" required>
                <input type="text" id="b_password" placeholder="Common Password" required>
                <input type="number" id="b_days" placeholder="Validity (Days)" required>
                <input type="number" id="b_qty" placeholder="Quantity (e.g. 10)" required>
                <button type="submit" class="btn btn-primary" style="width:100%;">Generate Batch</button>
            </form>
        </div>
    </div>

    <div class="box" id="dataSection">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <h2 style="margin:0;">📦 Data Pool &amp; Allocation</h2>
            <span class="pill">Uploaded: @@STAT_TOTAL_LEADS@@ &nbsp;·&nbsp; Pool left: @@STAT_UNASSIGNED@@ &nbsp;·&nbsp; Assigned: @@STAT_ASSIGNED@@ &nbsp;·&nbsp; Assigned left: @@STAT_ASSIGNED_LEFT@@</span>
        </div>
        <div class="grid" style="margin-top:14px; margin-bottom:0;">
            <div>
                <h3>Upload Data (.txt / .csv / .xlsx)</h3>
                <div class="hint">Uploaded emails go to the shared pool. Duplicate and invalid emails are skipped.</div>
                <form id="uploadForm" class="inline-form">
                    <input type="file" id="data_file" accept=".txt,.csv,.xlsx,.xlsm" required style="flex:1; min-width:210px; padding:7px; margin:0; background:#1a1d27; border:1px solid #343a4a; border-radius:6px; color:#eef0f4;">
                    <button type="submit" class="btn btn-primary">⬆ Upload</button>
                </form>
            </div>
            <div>
                <h3>Assign Data to User</h3>
                <div class="hint">Data is downloaded to the user's hidden local store only when they login/refresh.</div>
                <form id="assignDataForm" class="inline-form">
                    <select id="assign_user" required>@@USER_OPTIONS@@</select>
                    <input type="number" id="assign_count" min="1" placeholder="Qty" required>
                    <button type="submit" class="btn btn-primary">Assign</button>
                </form>
            </div>
        </div>
    </div>

    <div class="section-title">
        <h2 style="margin:0;">User List</h2>
        <button type="button" class="btn btn-delete" onclick="deleteSelected()">Delete Selected</button>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th><input type="checkbox" id="selectAll" onclick="toggleAll(this)"></th>
                    <th>ID</th><th>Username</th><th>Password</th><th>Status</th><th>Valid Until</th>
                    <th>Live Status</th><th>Setting</th><th>Data (Left / Assigned)</th><th>Total Sent</th><th>Last Report</th><th>Actions</th>
                </tr>
            </thead>
            <tbody>@@USER_ROWS@@</tbody>
        </table>
    </div>

    <div class="box" id="settingsSection" style="margin-top:22px;">
        <h2>⚙️ Admin Settings (Preset)</h2>
        <div class="hint">Create multiple named presets. Assign a preset to a user; on the user's PC those fields are hidden/locked and sent with admin values. Save with “Notify attached users” (or use Refresh) to show a Refresh popup on the user's app.</div>
        <div class="grid" style="margin-bottom:0;">
            <div>
                <input type="hidden" id="set_id">
                <span class="field-label">Setting Name *</span>
                <input type="text" id="set_name" placeholder="e.g. Campaign A" required>
                <div class="form-row">
                    <div><span class="field-label">Subject</span><input type="text" id="set_subject" placeholder="Email subject"></div>
                    <div><span class="field-label">Sender Name (optional)</span><input type="text" id="set_sender_name" placeholder="Sender display name"></div>
                </div>
                <span class="field-label">Plain Body</span>
                <textarea id="set_body" rows="3" placeholder="Plain text body"></textarea>
                <span class="field-label">HTML Content</span>
                <textarea id="set_html" rows="4" placeholder="HTML body / attachment content" style="font-family:Consolas,monospace;"></textarea>
                <div class="form-row-3">
                    <div><span class="field-label">Mode</span>
                        <select id="set_mode">
                            <option value="mode1">Mode 1 · Rand</option>
                            <option value="mode2">Mode 2 · Alpha</option>
                            <option value="mode3">Mode 3 · Blocks</option>
                            <option value="mode4">Mode 4 · Mix</option>
                            <option value="mode5">Mode 5 · Custom</option>
                        </select>
                    </div>
                    <div><span class="field-label">Attachment Name</span><input type="text" id="set_custom_att_name" value="attachment"></div>
                    <div><span class="field-label">Send HTML As</span>
                        <select id="set_delivery_mode">
                            <option value="attachment">Attachment (file)</option>
                            <option value="template">Template (inline)</option>
                        </select>
                    </div>
                </div>
                <div class="form-row-3">
                    <div><span class="field-label">Attachment Format</span>
                        <select id="set_export_format">
                            <option value=".pdf">.pdf</option>
                            <option value="Image">Image</option>
                            <option value="Image → PDF">Image → PDF</option>
                            <option value="Other">Other</option>
                        </select>
                    </div>
                    <div><span class="field-label">Image Format</span><input type="text" id="set_image_format" value=".png"></div>
                    <div><span class="field-label">Other Format</span><input type="text" id="set_other_format" value=".md"></div>
                </div>
                <div class="form-row-3">
                    <div><span class="field-label">Send Via</span>
                        <select id="set_send_method">
                            <option value="json">JSON (Gmail API)</option>
                            <option value="smtp">SMTP (App Password)</option>
                        </select>
                    </div>
                    <div><span class="field-label">Delay (sec)</span><input type="number" id="set_delay" min="0" max="60" value="2"></div>
                    <div><span class="field-label">Threads (1-5)</span><input type="number" id="set_workers" min="1" max="5" value="3"></div>
                </div>
                <div class="form-row">
                    <div><span class="field-label">Reply-To Email</span><input type="text" id="set_reply_email" placeholder="reply@example.com"></div>
                    <div><span class="field-label">Change Name After (emails)</span><input type="number" id="set_change_after" min="1" max="999" value="1"></div>
                </div>
                <div class="checks">
                    <label><input type="checkbox" id="set_reply_to"> Reply-To ON</label>
                    <label><input type="checkbox" id="set_unsubscribe"> Unsub ON</label>
                    <label><input type="checkbox" id="set_html_mode" checked> HTML ON</label>
                    <label><input type="checkbox" id="set_skip_sent" checked> Skip Sent ON</label>
                    <label><input type="checkbox" id="set_limit_reach" checked> Limit Reach ON</label>
                    <label><input type="checkbox" id="set_change_names"> Name Rotate ON</label>
                </div>
                <div class="checks">
                    <label><input type="checkbox" id="set_notify" checked> Notify attached users (send Refresh popup)</label>
                </div>
                <div style="display:flex; gap:8px; flex-wrap:wrap;">
                    <button type="button" class="btn btn-primary" onclick="saveSetting()">💾 Save Setting</button>
                    <button type="button" class="btn btn-outline" onclick="resetSettingForm()">＋ New / Reset</button>
                </div>
            </div>
            <div>
                <h3>Saved Settings</h3>
                <div class="table-wrap">
                    <table class="setting-list">
                        <thead><tr><th>ID</th><th>Name</th><th>Users</th><th>Updated</th><th>Actions</th></tr></thead>
                        <tbody>@@SETTING_ROWS@@</tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
const SETTINGS = @@SETTINGS_JSON@@;
let generatedText = "";

function showMsg(text, isError) {
    const msg = document.getElementById('message');
    msg.className = 'message ' + (isError ? 'error' : 'success');
    msg.innerText = text;
    msg.style.display = 'block';
    clearTimeout(window.__msgTimer);
    window.__msgTimer = setTimeout(() => { msg.style.display = 'none'; }, 4500);
}
function toggleAll(source) { document.querySelectorAll('.user-checkbox').forEach(cb => cb.checked = source.checked); }
function showResultBox(text) {
    generatedText = text;
    document.getElementById('resultText').innerText = text;
    document.getElementById('resultBox').style.display = 'block';
    window.scrollTo({ top: 0, behavior: 'smooth' });
}
function copyResults() { navigator.clipboard.writeText(generatedText).then(() => showMsg('Copied!', false)); }
async function apiJson(url, payload) {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    let data = {};
    try { data = await res.json(); } catch (e) {}
    if (!res.ok) throw new Error(data.detail || ('Request failed (' + res.status + ')'));
    return data;
}
function reloadSoon(ms) { setTimeout(() => location.reload(), ms || 900); }

document.getElementById('createSingleForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const btn = e.target.querySelector('button'); btn.innerText = '...'; btn.disabled = true;
    const data = { username: document.getElementById('s_username').value, password: document.getElementById('s_password').value, days_valid: parseInt(document.getElementById('s_days').value) };
    try {
        const result = await apiJson('/admin/create_user', data);
        showMsg(result.message, false); showResultBox(result.copy_text); e.target.reset(); reloadSoon(3500);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
    finally { btn.innerText = 'Create User'; btn.disabled = false; }
});

document.getElementById('createBatchForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const btn = e.target.querySelector('button'); btn.innerText = '...'; btn.disabled = true;
    const data = { base_username: document.getElementById('b_username').value, password: document.getElementById('b_password').value, days_valid: parseInt(document.getElementById('b_days').value), quantity: parseInt(document.getElementById('b_qty').value) };
    try {
        const result = await apiJson('/admin/batch_create', data);
        showMsg(result.message, false); showResultBox(result.copy_text); e.target.reset(); reloadSoon(3500);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
    finally { btn.innerText = 'Generate Batch'; btn.disabled = false; }
});

async function deleteSelected() {
    const checkboxes = document.querySelectorAll('.user-checkbox:checked');
    if (checkboxes.length === 0) return showMsg('Select users to delete.', true);
    if (!confirm('Delete ' + checkboxes.length + ' users? Their assigned data returns to the pool.')) return;
    const usernames = Array.from(checkboxes).map(cb => cb.value);
    try {
        const result = await apiJson('/admin/bulk_delete', { usernames: usernames });
        showMsg(result.message, false); reloadSoon(700);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
}

async function forceLogout(btn) {
    const username = btn.dataset.username;
    if (!confirm('Force logout ' + username + '?')) return;
    try {
        await apiJson('/admin/force_logout/' + encodeURIComponent(username), {});
        showMsg('User logged out successfully!', false); reloadSoon(700);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
}

async function refreshUser(btn) {
    const username = btn.dataset.username;
    try {
        await apiJson('/admin/refresh_user/' + encodeURIComponent(username), {});
        showMsg('Refresh queued for ' + username + '. Popup will appear when their app is online.', false);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
}

async function assignSetting(select) {
    const username = select.dataset.username;
    const val = select.value;
    const settingId = val ? parseInt(val) : null;
    try {
        const result = await apiJson('/admin/assign_setting', { username: username, setting_id: settingId });
        showMsg(result.message, false);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
}

document.getElementById('uploadForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const fileInput = document.getElementById('data_file');
    if (!fileInput.files.length) return showMsg('Choose a file first.', true);
    const fd = new FormData();
    fd.append('file', fileInput.files[0]);
    const btn = e.target.querySelector('button'); btn.innerText = 'Uploading...'; btn.disabled = true;
    try {
        const res = await fetch('/admin/upload_data', { method: 'POST', body: fd });
        let data = {};
        try { data = await res.json(); } catch (err) {}
        if (!res.ok) throw new Error(data.detail || 'Upload failed');
        showMsg(data.message, false); reloadSoon(1500);
    } catch (err) { showMsg(err.message || 'Upload failed', true); }
    finally { btn.innerText = '⬆ Upload'; btn.disabled = false; }
});

document.getElementById('assignDataForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const username = document.getElementById('assign_user').value;
    const count = parseInt(document.getElementById('assign_count').value);
    if (!username) return showMsg('Select a user first.', true);
    if (!count || count < 1) return showMsg('Enter a valid quantity.', true);
    try {
        const result = await apiJson('/admin/assign_data', { username: username, count: count });
        showMsg(result.message, false); reloadSoon(900);
    } catch (err) { showMsg(err.message || 'Assign failed', true); }
});

function val(id) { return document.getElementById(id).value; }
function checked(id) { return document.getElementById(id).checked; }
function setVal(id, value) { document.getElementById(id).value = (value === null || value === undefined) ? '' : value; }
function setChecked(id, value) { document.getElementById(id).checked = !!value; }

function resetSettingForm() {
    setVal('set_id', '');
    setVal('set_name', '');
    setVal('set_subject', '');
    setVal('set_sender_name', '');
    setVal('set_body', '');
    setVal('set_html', '');
    setVal('set_mode', 'mode1');
    setVal('set_custom_att_name', 'attachment');
    setVal('set_delivery_mode', 'attachment');
    setVal('set_export_format', '.pdf');
    setVal('set_image_format', '.png');
    setVal('set_other_format', '.md');
    setVal('set_send_method', 'json');
    setVal('set_delay', 2);
    setVal('set_workers', 3);
    setVal('set_reply_email', '');
    setVal('set_change_after', 1);
    setChecked('set_reply_to', false);
    setChecked('set_unsubscribe', false);
    setChecked('set_html_mode', true);
    setChecked('set_skip_sent', true);
    setChecked('set_limit_reach', true);
    setChecked('set_change_names', false);
    setChecked('set_notify', true);
}

function editSetting(id) {
    const s = SETTINGS.find(x => x.id === id);
    if (!s) return showMsg('Setting not found in page data. Reload page.', true);
    setVal('set_id', s.id);
    setVal('set_name', s.name);
    setVal('set_subject', s.subject);
    setVal('set_sender_name', s.sender_name);
    setVal('set_body', s.body);
    setVal('set_html', s.html);
    setVal('set_mode', s.mode);
    setVal('set_custom_att_name', s.custom_att_name);
    setVal('set_delivery_mode', s.delivery_mode);
    setVal('set_export_format', s.export_format);
    setVal('set_image_format', s.image_format);
    setVal('set_other_format', s.other_format);
    setVal('set_send_method', s.send_method);
    setVal('set_delay', s.delay);
    setVal('set_workers', s.workers);
    setVal('set_reply_email', s.reply_email);
    setVal('set_change_after', s.change_after);
    setChecked('set_reply_to', s.reply_to);
    setChecked('set_unsubscribe', s.unsubscribe);
    setChecked('set_html_mode', s.html_mode);
    setChecked('set_skip_sent', s.skip_sent);
    setChecked('set_limit_reach', s.limit_reach);
    setChecked('set_change_names', s.change_names);
    setChecked('set_notify', true);
    document.getElementById('settingsSection').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function saveSetting() {
    const name = val('set_name').trim();
    if (!name) return showMsg('Setting name is required.', true);
    const idVal = val('set_id');
    const payload = {
        id: idVal ? parseInt(idVal) : null,
        name: name,
        notify: checked('set_notify'),
        config: {
            subject: val('set_subject'),
            body: val('set_body'),
            html: val('set_html'),
            sender_name: val('set_sender_name'),
            mode: val('set_mode'),
            custom_att_name: val('set_custom_att_name'),
            export_format: val('set_export_format'),
            image_format: val('set_image_format'),
            other_format: val('set_other_format'),
            delivery_mode: val('set_delivery_mode'),
            reply_to: checked('set_reply_to'),
            reply_email: val('set_reply_email'),
            unsubscribe: checked('set_unsubscribe'),
            html_mode: checked('set_html_mode'),
            skip_sent: checked('set_skip_sent'),
            limit_reach: checked('set_limit_reach'),
            change_names: checked('set_change_names'),
            change_after: parseInt(val('set_change_after')) || 1,
            delay: parseInt(val('set_delay')) || 0,
            workers: parseInt(val('set_workers')) || 1,
            send_method: val('set_send_method')
        }
    };
    try {
        const result = await apiJson('/admin/settings/save', payload);
        showMsg(result.message, false); reloadSoon(900);
    } catch (err) { showMsg(err.message || 'Save failed', true); }
}

async function deleteSetting(id) {
    if (!confirm('Delete this setting? Attached users will be detached (their local hidden fields reset on next refresh/login).')) return;
    try {
        const result = await apiJson('/admin/settings/delete/' + id, {});
        showMsg(result.message, false); reloadSoon(700);
    } catch (err) { showMsg(err.message || 'Delete failed', true); }
}

async function refreshSetting(id) {
    try {
        const result = await apiJson('/admin/settings/refresh/' + id, {});
        showMsg(result.message, false);
    } catch (err) { showMsg(err.message || 'Refresh failed', true); }
}
</script>
</body>
</html>
"""


@app.get("/admin/dashboard", response_class=HTMLResponse)
def admin_dashboard(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        return RedirectResponse(url="/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    delete_expired_users(session)
    users = session.exec(select(User).order_by(User.id.desc())).all()
    settings = session.exec(select(Setting).order_by(Setting.id.desc())).all()

    now = utcnow()
    total_leads = session.exec(select(func.count()).select_from(Lead)).one()
    unassigned_leads = session.exec(select(func.count()).select_from(Lead).where(Lead.owner.is_(None))).one()
    assigned_rows = session.exec(
        select(Lead.owner, func.count(Lead.id)).where(Lead.owner.is_not(None)).group_by(Lead.owner)
    ).all()
    assigned_counts = {owner: int(count) for owner, count in assigned_rows}
    remaining_rows = session.exec(
        select(Lead.owner, func.count(Lead.id))
        .where(Lead.owner.is_not(None), Lead.sent.is_(False)).group_by(Lead.owner)
    ).all()
    remaining_counts = {owner: int(count) for owner, count in remaining_rows}
    total_assigned_left = sum(remaining_counts.values())

    rows_html = ""
    online_count = 0
    total_sent = 0
    for u in users:
        valid = _as_utc(u.valid_until)
        is_expired = bool(valid and valid < now)
        status_text, color = ("Expired", "red") if is_expired else ("Active", "#2dd4bf")
        valid_str = valid.strftime("%Y-%m-%d %H:%M") if valid else "—"
        is_online = False
        if u.session_token and u.last_active:
            la = _as_utc(u.last_active)
            if la and (now - la).total_seconds() < SESSION_ACTIVE_WINDOW_SECONDS:
                is_online = True
        if is_online:
            online_count += 1
            login_status = '<span style="color:#2dd4bf; font-weight:bold;">🟢 Logged In</span>'
        else:
            login_status = '<span style="color:#8b93a7;">🔴 Offline</span>'
        total_sent += int(u.total_sent or 0)

        options = ['<option value="">— None —</option>']
        for s in settings:
            selected = ' selected' if u.setting_id == s.id else ''
            options.append(f'<option value="{s.id}"{selected}>{html_escape(s.name)}</option>')
        options_html = "".join(options)

        uname_html = html_escape(u.username)
        uname_attr = html_escape(u.username, quote=True)
        pw_html = html_escape(u.plain_password or "")
        action_btns = []
        if is_online:
            action_btns.append(f'<button class="btn-force-logout" data-username="{uname_attr}" onclick="forceLogout(this)">Force Logout</button>')
        action_btns.append(f'<button class="btn-outline btn-sm" data-username="{uname_attr}" onclick="refreshUser(this)">🔄 Refresh</button>')
        last_report = _as_utc(u.last_report_at)
        last_report_str = last_report.strftime("%Y-%m-%d %H:%M") if last_report else "—"
        data_assigned_user = assigned_counts.get(u.username, 0)
        data_left_user = remaining_counts.get(u.username, 0)
        data_cell = f'<b style="color:#2dd4bf;">{data_left_user}</b> / {data_assigned_user}'
        if data_assigned_user and data_left_user == 0:
            data_cell = f'<b style="color:#8b93a7;">0</b> / {data_assigned_user} <span class="pill">done</span>'

        rows_html += f"""
        <tr>
            <td><input type="checkbox" class="user-checkbox" value="{uname_attr}"></td>
            <td>{u.id}</td>
            <td><b>{uname_html}</b></td>
            <td class="pw">{pw_html}</td>
            <td style="color:{color}; font-weight:bold;">{status_text}</td>
            <td>{valid_str}</td>
            <td>{login_status}</td>
            <td><select class="mini-select" data-username="{uname_attr}" onchange="assignSetting(this)">{options_html}</select></td>
            <td>{data_cell}</td>
            <td>{int(u.total_sent or 0)}</td>
            <td>{last_report_str}</td>
            <td class="actions">{''.join(action_btns)}</td>
        </tr>
        """

    if not rows_html:
        rows_html = '<tr><td colspan="12" style="text-align:center; color:#8b93a7;">No users found.</td></tr>'

    setting_rows = ""
    settings_js = []
    user_counts = {}
    for u in users:
        if u.setting_id is not None:
            user_counts[u.setting_id] = user_counts.get(u.setting_id, 0) + 1
    for s in settings:
        cfg = _setting_config(s)
        updated = _as_utc(s.updated_at)
        updated_str = updated.strftime("%Y-%m-%d %H:%M") if updated else "—"
        attached = user_counts.get(s.id, 0)
        setting_rows += f"""
        <tr>
            <td>{s.id}</td>
            <td><b>{html_escape(s.name)}</b></td>
            <td>{attached} user(s)</td>
            <td>{updated_str}</td>
            <td class="actions">
                <button class="btn btn-sm btn-primary" onclick="editSetting({s.id})">Edit</button>
                <button class="btn btn-sm btn-outline" onclick="refreshSetting({s.id})">Refresh Users</button>
                <button class="btn btn-sm btn-danger-outline" onclick="deleteSetting({s.id})">Delete</button>
            </td>
        </tr>
        """
        item = {"id": s.id, "name": s.name}
        item.update(cfg)
        item["updated_at"] = updated_str
        settings_js.append(item)
    if not setting_rows:
        setting_rows = '<tr><td colspan="5" style="text-align:center; color:#8b93a7;">No settings yet.</td></tr>'

    settings_json = json.dumps(settings_js, ensure_ascii=False).replace("</", "<\\/")
    user_options = "".join(f'<option value="{html_escape(u.username, quote=True)}">{html_escape(u.username)}</option>' for u in users)

    page = DASHBOARD_TEMPLATE
    replacements = {
        "@@STAT_TOTAL_USERS@@": str(len(users)),
        "@@STAT_ONLINE@@": str(online_count),
        "@@STAT_TOTAL_SENT@@": str(total_sent),
        "@@STAT_TOTAL_LEADS@@": str(int(total_leads or 0)),
        "@@STAT_UNASSIGNED@@": str(int(unassigned_leads or 0)),
        "@@STAT_ASSIGNED@@": str(int(total_leads or 0) - int(unassigned_leads or 0)),
        "@@STAT_ASSIGNED_LEFT@@": str(total_assigned_left),
        "@@STAT_SETTINGS@@": str(len(settings)),
        "@@USER_ROWS@@": rows_html,
        "@@SETTING_ROWS@@": setting_rows,
        "@@SETTINGS_JSON@@": settings_json,
        "@@USER_OPTIONS@@": user_options or '<option value="">No users</option>',
    }
    for key, value in replacements.items():
        page = page.replace(key, value)
    return page


@app.post("/admin/create_user")
async def create_user(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        username, password, days = data.get("username"), data.get("password"), int(data.get("days_valid"))
        if not username or not password:
            raise HTTPException(status_code=400, detail="Required fields missing")
        if session.exec(select(User).where(User.username == username)).first():
            raise HTTPException(status_code=400, detail="User exists")

        now = utcnow()
        new_user = User(username=username, hashed_password=get_password_hash(password), plain_password=password,
                        valid_until=now + timedelta(days=days))
        session.add(new_user)
        session.commit()

        expiry = now + timedelta(days=days)
        copy_text = (
            "👻 GHOST MAILER - USER DETAILS 👻\n"
            "───────────────────────────────\n"
            f"Username: {username}\nPassword: {password}\n"
            f"Valid Until: {expiry.strftime('%Y-%m-%d %H:%M')}\n"
            "───────────────────────────────\n"
            f"🔗 Login URL: {PUBLIC_URL}/login"
        )
        return {"message": f"User {username} created", "copy_text": copy_text}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/admin/batch_create")
async def batch_create(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        base, pwd, days, qty = data.get("base_username"), data.get("password"), int(data.get("days_valid")), int(data.get("quantity"))
        if not base or not pwd or qty < 1:
            raise HTTPException(status_code=400, detail="Required fields missing")
        now = utcnow()
        expiry = now + timedelta(days=days)
        created = []
        hashed = get_password_hash(pwd)
        for i in range(1, qty + 1):
            uname = f"{base}{i}"
            if not session.exec(select(User).where(User.username == uname)).first():
                session.add(User(username=uname, hashed_password=hashed, plain_password=pwd, valid_until=expiry))
                created.append(uname)
        session.commit()

        copy_text = (
            "👻 GHOST MAILER - BATCH USERS 👻\n"
            "───────────────────────────────\n"
            f"Total: {len(created)}\nPassword: {pwd}\n"
            f"Valid Until: {expiry.strftime('%Y-%m-%d %H:%M')}\n"
            "───────────────────────────────\n" + "\n".join(created) +
            f"\n───────────────────────────────\n🔗 Login URL: {PUBLIC_URL}/login"
        )
        return {"message": f"Created {len(created)} users", "copy_text": copy_text}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/admin/bulk_delete")
async def bulk_delete(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        for uname in data.get("usernames", []):
            user = session.exec(select(User).where(User.username == uname)).first()
            if user:
                free_user_leads(session, uname)
                session.delete(user)
        session.commit()
        return {"message": "Users deleted"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/admin/force_logout/{username}")
async def force_logout(username: str, request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    user = session.exec(select(User).where(User.username == username)).first()
    if user:
        user.session_token = None
        user.last_active = None
        session.add(user)
        session.commit()
        _clear_report_lease(username)
    return {"status": "ok"}


# --- Admin: Data pool ---
@app.post("/admin/upload_data")
async def admin_upload_data(request: Request, file: UploadFile = File(...), session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="File is empty")
    try:
        rows = parse_upload_rows(file.filename or "", raw)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    existing = {str(e).lower() for e in session.exec(select(Lead.email)).all()}
    added = skipped_dup = skipped_invalid = 0
    now = utcnow()
    for row in rows:
        email = one_line(row.get("email", ""))
        if not EMAIL_RE.fullmatch(email):
            skipped_invalid += 1
            continue
        low = email.lower()
        if low in existing:
            skipped_dup += 1
            continue
        existing.add(low)
        session.add(Lead(email=email, name=one_line(row.get("name", "")),
                         company=one_line(row.get("company", "")), uploaded_at=now))
        added += 1
    session.commit()
    remaining = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner.is_(None))).one() or 0)
    return {
        "message": f"Uploaded {added} leads (duplicates: {skipped_dup}, invalid: {skipped_invalid}). Pool remaining: {remaining}",
        "added": added, "duplicates": skipped_dup, "invalid": skipped_invalid, "remaining": remaining,
    }


@app.post("/admin/assign_data")
async def admin_assign_data(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        username = str(data.get("username") or "").strip()
        count = int(data.get("count") or 0)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")
    if not username or count < 1:
        raise HTTPException(status_code=400, detail="Select a user and enter a valid count")
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    unassigned = session.exec(
        select(Lead).where(Lead.owner.is_(None)).order_by(Lead.id).limit(count)
    ).all()
    remaining_total = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner.is_(None))).one() or 0)
    if len(unassigned) < count:
        raise HTTPException(status_code=400, detail=f"Only {remaining_total} leads remaining in pool")
    for lead in unassigned:
        lead.owner = username
        session.add(lead)
    user.refresh_pending = True
    session.add(user)
    session.commit()
    user_total = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner == username)).one() or 0)
    return {
        "message": f"Assigned {count} leads to {username}. Their total data: {user_total}. Pool remaining: {remaining_total - count}. Refresh popup queued.",
        "assigned": count, "user_total": user_total, "pool_remaining": remaining_total - count,
    }


@app.post("/admin/refresh_user/{username}")
async def admin_refresh_user(username: str, request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.refresh_pending = True
    session.add(user)
    session.commit()
    return {"status": "ok", "message": f"Refresh queued for {username}"}


# --- Admin: Settings ---
@app.post("/admin/settings/save")
async def admin_setting_save(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        name = one_line(data.get("name"))
        if not name:
            raise HTTPException(status_code=400, detail="Setting name is required")
        cfg = normalize_setting(data.get("config") or {})
        setting_id = data.get("id")
        notify = bool(data.get("notify", True))

        if setting_id:
            setting = session.get(Setting, int(setting_id))
            if not setting:
                raise HTTPException(status_code=404, detail="Setting not found")
            duplicate = session.exec(select(Setting).where(Setting.name == name)).first()
            if duplicate and duplicate.id != setting.id:
                raise HTTPException(status_code=400, detail="Another setting with this name already exists")
            setting.name = name
            setting.config = json.dumps(cfg, ensure_ascii=False)
            setting.updated_at = utcnow()
        else:
            if session.exec(select(Setting).where(Setting.name == name)).first():
                raise HTTPException(status_code=400, detail="Setting name already exists")
            setting = Setting(name=name, config=json.dumps(cfg, ensure_ascii=False), updated_at=utcnow())
        session.add(setting)
        session.commit()
        session.refresh(setting)

        notified = 0
        if notify:
            attached = session.exec(select(User).where(User.setting_id == setting.id)).all()
            for user in attached:
                user.refresh_pending = True
                session.add(user)
                notified += 1
            session.commit()
        return {"message": f"Setting '{name}' saved. Notified {notified} attached user(s).", "id": setting.id}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/admin/settings/delete/{setting_id}")
async def admin_setting_delete(setting_id: int, request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    setting = session.get(Setting, setting_id)
    if not setting:
        raise HTTPException(status_code=404, detail="Setting not found")
    attached = session.exec(select(User).where(User.setting_id == setting_id)).all()
    for user in attached:
        user.setting_id = None
        user.refresh_pending = True
        session.add(user)
    session.delete(setting)
    session.commit()
    return {"message": f"Setting deleted. {len(attached)} user(s) detached."}


@app.post("/admin/settings/refresh/{setting_id}")
async def admin_setting_refresh(setting_id: int, request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    setting = session.get(Setting, setting_id)
    if not setting:
        raise HTTPException(status_code=404, detail="Setting not found")
    attached = session.exec(select(User).where(User.setting_id == setting_id)).all()
    for user in attached:
        user.refresh_pending = True
        session.add(user)
    session.commit()
    return {"message": f"Refresh popup queued for {len(attached)} user(s)."}


@app.post("/admin/assign_setting")
async def admin_assign_setting(request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
        username = str(data.get("username") or "").strip()
        setting_id = data.get("setting_id")
        setting_id = int(setting_id) if setting_id not in (None, "") else None
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    setting_name = None
    if setting_id is not None:
        setting = session.get(Setting, setting_id)
        if not setting:
            raise HTTPException(status_code=404, detail="Setting not found")
        setting_name = setting.name
    user.setting_id = setting_id
    user.refresh_pending = True
    session.add(user)
    session.commit()
    if setting_name:
        return {"message": f"Setting '{setting_name}' assigned to {username}. Refresh popup queued."}
    return {"message": f"Setting removed from {username}. Refresh popup queued."}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
