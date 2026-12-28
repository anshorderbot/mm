from fastapi import FastAPI, HTTPException, Depends, Request, Form, status, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel, Field as PydanticField
from sqlmodel import Field, Session, SQLModel, create_engine, select
from sqlalchemy import func, delete as sa_delete, update as sa_update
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
PUBLIC_URL = os.getenv("PUBLIC_URL", "https://ghostmailer.up.railway.app").rstrip("/")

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
                "batch_id": "INTEGER",
            }
            for col, typ in lead_additions.items():
                if col not in lead_cols:
                    conn.exec_driver_sql(f"ALTER TABLE lead ADD COLUMN {col} {typ}")
            # Legacy rows get NULL from ALTER TABLE; treat them as unsent.
            conn.exec_driver_sql("UPDATE lead SET sent = 0 WHERE sent IS NULL")
            conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_lead_batch_id ON lead (batch_id)")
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


class UploadBatch(SQLModel, table=True):
    """One uploaded data file (batch). Leads keep batch_id so admin can
    export / delete a specific uploaded file or its leftover data."""
    id: int | None = Field(default=None, primary_key=True)
    filename: str = Field(default="")
    uploaded_at: datetime = Field(default_factory=utcnow)
    total_rows: int = Field(default=0)
    skipped_duplicates: int = Field(default=0)
    skipped_invalid: int = Field(default=0)


class Lead(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(index=True)
    name: str = Field(default="")
    company: str = Field(default="")
    owner: str | None = Field(default=None, index=True, nullable=True)
    batch_id: int | None = Field(default=None, index=True, nullable=True)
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


# --- Batch / data export helpers ---
EXPORT_COLUMNS = (Lead.email, Lead.name, Lead.company, Lead.batch_id, Lead.owner,
                  Lead.sent, Lead.sent_at, Lead.uploaded_at)


def _clean_filename(name: str) -> str:
    base = str(name or "upload").replace("\\", "/").split("/")[-1].strip()
    return (base or "upload")[:180]


def _batch_condition(batch_id: int):
    """batch_id=0 (or any falsy value) = legacy leads uploaded before file tracking."""
    bid = int(batch_id or 0)
    return Lead.batch_id.is_(None) if bid == 0 else Lead.batch_id == bid


def _fmt_dt(value) -> str:
    dt = _as_utc(value)
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ""


def _batch_name_map(session: Session) -> dict:
    return {b.id: (b.filename or f"Upload #{b.id}") for b in session.exec(select(UploadBatch)).all()}


def _export_response(rows, batch_names: dict, filename: str, extra_headers: dict | None = None):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["email", "name", "company", "source_file", "owner", "status", "sent_at", "uploaded_at"])
    for email, name, company, batch_id, owner, sent, sent_at, uploaded_at in rows:
        source = batch_names.get(batch_id)
        if source is None:
            source = "Earlier uploads" if batch_id is None else f"Batch #{batch_id}"
        writer.writerow([
            email or "", name or "", company or "", source, owner or "",
            "sent" if sent else "unsent", _fmt_dt(sent_at), _fmt_dt(uploaded_at),
        ])
    data = "\ufeff" + buf.getvalue()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(filename or "")).strip("_") or "export.csv"
    if not safe.lower().endswith(".csv"):
        safe += ".csv"
    headers = {
        "Content-Disposition": f'attachment; filename="{safe}"',
        "Cache-Control": "no-store",
    }
    if extra_headers:
        headers.update(extra_headers)
    return Response(content=data.encode("utf-8"), media_type="text/csv; charset=utf-8", headers=headers)


def _notify_refresh(session: Session, usernames) -> None:
    names = {str(n).strip() for n in (usernames or []) if str(n or "").strip()}
    if not names:
        return
    session.execute(sa_update(User).where(User.username.in_(list(names))).values(refresh_pending=True))


def _prune_empty_batches(session: Session) -> None:
    used = {bid for bid in session.exec(select(Lead.batch_id).where(Lead.batch_id.is_not(None)).distinct()).all()
            if bid is not None}
    for batch in session.exec(select(UploadBatch)).all():
        if batch.id not in used:
            session.delete(batch)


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
    .btn:disabled { opacity: .35; cursor: not-allowed; }
    .toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
    .toolbar select { width: auto; margin: 0; min-width: 190px; }
    .assign-row { display: flex; gap: 6px; align-items: center; margin-bottom: 7px; }
    .assign-row select { flex: 1; margin: 0; min-width: 140px; }
    .assign-row input[type="number"] { width: 88px; margin: 0; }
    .assign-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 4px; }
    .batch-file { max-width: 280px; overflow-wrap: anywhere; font-weight: bold; }
    .batch-table td { vertical-align: middle; }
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
                <h3>Assign Data to Users (file-wise)</h3>
                <div class="hint">Choose the source file, then add one row per user and quantity. Example: File A → user1 100, user2 50, user3 25. Data reaches the user's hidden local store on login/refresh. Nothing is assigned if the file doesn't have enough unassigned leads.</div>
                <form id="assignDataForm">
                    <span class="field-label">Source File / Batch</span>
                    <select id="assign_batch" required>@@BATCH_OPTIONS@@</select>
                    <span class="field-label">Recipients (User + Qty)</span>
                    <div id="assignRows"></div>
                    <div class="assign-actions">
                        <button type="button" class="btn btn-outline btn-sm" onclick="addAssignRow()">＋ Add User Row</button>
                        <button type="submit" class="btn btn-primary">Assign</button>
                    </div>
                </form>
            </div>
        </div>

        <h3 style="margin-top:18px;">Uploaded Files / Batches</h3>
        <div class="hint">Galat file upload ho gayi ho to yahan se poora file delete karo. Bhejne ke baad bacha hua (unsent) data bhi export ya delete kar sakte ho. "Delete File" us file ke saare leads (sent + assigned) hata deta hai.</div>
        <div class="table-wrap">
            <table class="batch-table">
                <thead>
                    <tr>
                        <th>File</th><th>Uploaded</th><th>Total</th><th>Pool (Unassigned)</th>
                        <th>Assigned Left</th><th>Sent</th><th>Leftover (Unsent)</th><th>Actions</th>
                    </tr>
                </thead>
                <tbody>@@BATCH_ROWS@@</tbody>
            </table>
        </div>
    </div>

    <div class="section-title">
        <h2 style="margin:0;">User List</h2>
        <div class="toolbar">
            <select id="userDataScope" title="Export / delete ke liye data scope">
                <option value="left">Remaining (unsent) data only</option>
                <option value="all">All data (sent + unsent)</option>
            </select>
            <button type="button" class="btn btn-sm btn-outline" onclick="exportSelected()">⬇ Export Selected Data</button>
            <button type="button" class="btn btn-sm btn-danger-outline" onclick="deleteSelectedData()">🗑 Delete Selected Data</button>
            <button type="button" class="btn btn-sm btn-delete" onclick="deleteSelected()">Delete Selected Users</button>
        </div>
    </div>
    <div class="hint">Checkboxes se 3-4 (ya jitne bhi) users select karo → unka data ek hi CSV file me export ya ek saath delete kar sakte ho. Selected scope upar dropdown se choose hota hai.</div>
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
const BATCHES = @@BATCHES_JSON@@;
const USERS = @@USER_LIST_JSON@@;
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

function selectedUsers() {
    return Array.from(document.querySelectorAll('.user-checkbox:checked')).map(cb => cb.value);
}

async function deleteSelected() {
    const usernames = selectedUsers();
    if (usernames.length === 0) return showMsg('Select users to delete.', true);
    if (!confirm('Delete ' + usernames.length + ' user account(s)? Their assigned data returns to the pool.')) return;
    try {
        const result = await apiJson('/admin/bulk_delete', { usernames: usernames });
        showMsg(result.message, false); reloadSoon(700);
    } catch (err) { showMsg(err.message || 'Network error!', true); }
}

async function downloadFromUrl(url, fallbackName) {
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) {
        let data = {};
        try { data = await res.json(); } catch (e) {}
        throw new Error(data.detail || ('Download failed (' + res.status + ')'));
    }
    const blob = await res.blob();
    let name = fallbackName || 'export.csv';
    const cd = res.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="?([^";]+)"?/i);
    if (m) name = m[1];
    const link = document.createElement('a');
    const objectUrl = URL.createObjectURL(blob);
    link.href = objectUrl; link.download = name;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 5000);
    return { name: name, count: res.headers.get('X-Export-Count') };
}

async function exportBatch(id, scope) {
    try {
        const info = await downloadFromUrl('/admin/export/batch/' + id + '?scope=' + encodeURIComponent(scope), 'batch_' + id + '_' + scope + '.csv');
        showMsg('Exported ' + info.name + (info.count !== null ? ' (' + info.count + ' leads)' : ''), false);
    } catch (err) { showMsg(err.message || 'Export failed', true); }
}

async function deleteBatch(id, scope) {
    const b = BATCHES.find(x => x.id === id) || { filename: 'this file', total: 0, left: 0 };
    const count = scope === 'left' ? b.left : b.total;
    if (!count) return showMsg('Nothing to delete in this file for the selected option.', true);
    const text = scope === 'left'
        ? 'Delete ' + count + ' leftover (unsent) lead(s) from "' + b.filename + '"? Assigned users will lose this leftover data. This cannot be undone.'
        : 'Delete ENTIRE file "' + b.filename + '" (' + b.total + ' leads, including sent + assigned)? Assigned users will also lose this data. This cannot be undone.';
    if (!confirm(text)) return;
    try {
        const result = await apiJson('/admin/batches/delete/' + id, { scope: scope });
        showMsg(result.message, false); reloadSoon(900);
    } catch (err) { showMsg(err.message || 'Delete failed', true); }
}

async function exportSelected() {
    const names = selectedUsers();
    if (names.length === 0) return showMsg('Select users first (checkboxes in User List).', true);
    const scope = val('userDataScope');
    const qs = names.map(n => 'usernames=' + encodeURIComponent(n)).join('&');
    try {
        const info = await downloadFromUrl('/admin/export/users?' + qs + '&scope=' + encodeURIComponent(scope), 'selected_users_' + scope + '.csv');
        showMsg('Exported ' + names.length + ' user(s) data' + (info.count !== null ? ' (' + info.count + ' leads)' : '') + ' → ' + info.name, false);
    } catch (err) { showMsg(err.message || 'Export failed', true); }
}

async function deleteSelectedData() {
    const names = selectedUsers();
    if (names.length === 0) return showMsg('Select users first (checkboxes in User List).', true);
    const scope = val('userDataScope');
    const scopeText = scope === 'left' ? 'remaining (unsent)' : 'ALL (sent + unsent)';
    if (!confirm('Delete ' + scopeText + ' data of ' + names.length + ' selected user(s)?\nLeads will be removed permanently (NOT returned to pool).')) return;
    try {
        const result = await apiJson('/admin/users/delete_data', { usernames: names, scope: scope });
        showMsg(result.message, false); reloadSoon(900);
    } catch (err) { showMsg(err.message || 'Delete failed', true); }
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

function addAssignRow() {
    const wrap = document.getElementById('assignRows');
    const row = document.createElement('div');
    row.className = 'assign-row';
    const sel = document.createElement('select');
    sel.className = 'assign-user';
    if (!USERS.length) {
        const o = document.createElement('option'); o.value = ''; o.textContent = 'No users'; sel.appendChild(o);
    }
    USERS.forEach(function(uname) {
        const o = document.createElement('option'); o.value = uname; o.textContent = uname; sel.appendChild(o);
    });
    const qty = document.createElement('input');
    qty.type = 'number'; qty.min = '1'; qty.placeholder = 'Qty'; qty.className = 'assign-qty'; qty.required = true;
    const rm = document.createElement('button');
    rm.type = 'button'; rm.className = 'btn btn-sm btn-danger-outline'; rm.textContent = '✕'; rm.title = 'Remove row';
    rm.addEventListener('click', function() { row.remove(); });
    row.appendChild(sel); row.appendChild(qty); row.appendChild(rm);
    wrap.appendChild(row);
}

document.getElementById('assignDataForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const batchId = document.getElementById('assign_batch').value;
    const rows = Array.from(document.querySelectorAll('#assignRows .assign-row'));
    if (rows.length === 0) return showMsg('Add at least one user row (＋ Add User Row).', true);
    const items = [];
    for (const row of rows) {
        const username = row.querySelector('.assign-user').value;
        const count = parseInt(row.querySelector('.assign-qty').value);
        if (!username) return showMsg('Select a user in every row.', true);
        if (!count || count < 1) return showMsg('Enter a valid quantity (1+) in every row.', true);
        items.push({ username: username, count: count });
    }
    const btn = e.target.querySelector('button[type="submit"]'); btn.innerText = 'Assigning...'; btn.disabled = true;
    try {
        const result = await apiJson('/admin/assign_data', { batch_id: batchId, items: items });
        showMsg(result.message, false); reloadSoon(1400);
    } catch (err) { showMsg(err.message || 'Assign failed', true); }
    finally { btn.innerText = 'Assign'; btn.disabled = false; }
});
addAssignRow();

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

    def _js_json(obj):
        # Safe inside <script>: escape HTML-significant chars (< > &) as JSON unicode escapes.
        return (json.dumps(obj, ensure_ascii=False)
                .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))

    settings_json = _js_json(settings_js)

    # ---- Uploaded files / batches (with per-batch counts) ----
    batch_objs = session.exec(select(UploadBatch).order_by(UploadBatch.id.desc())).all()

    def _group_counts(stmt):
        return {bid: int(cnt) for bid, cnt in session.exec(stmt).all()}

    b_total = _group_counts(select(Lead.batch_id, func.count()).group_by(Lead.batch_id))
    b_pool = _group_counts(select(Lead.batch_id, func.count()).where(Lead.owner.is_(None)).group_by(Lead.batch_id))
    b_aleft = _group_counts(select(Lead.batch_id, func.count()).where(Lead.owner.is_not(None), Lead.sent.is_(False)).group_by(Lead.batch_id))
    b_sent = _group_counts(select(Lead.batch_id, func.count()).where(Lead.sent.is_(True)).group_by(Lead.batch_id))

    def _batch_entry(bid, filename, uploaded_at):
        total_n = b_total.get(bid, 0)
        sent_n = b_sent.get(bid, 0)
        return {
            "id": int(bid or 0),
            "filename": filename or "upload",
            "uploaded_at": _as_utc(uploaded_at),
            "total": total_n,
            "pool": b_pool.get(bid, 0),
            "assigned_left": b_aleft.get(bid, 0),
            "sent": sent_n,
            "left": max(0, total_n - sent_n),
        }

    batch_entries = []
    seen_batch_ids = set()
    for b in batch_objs:
        seen_batch_ids.add(b.id)
        batch_entries.append(_batch_entry(b.id, b.filename, b.uploaded_at))
    for bid in sorted(k for k in b_total if k is not None and k not in seen_batch_ids):
        batch_entries.append(_batch_entry(bid, f"Batch #{bid}", None))
    if None in b_total:
        batch_entries.append(_batch_entry(None, "Earlier uploads (no file)", None))

    batch_rows = ""
    batch_options = []
    for b in batch_entries:
        left = b["left"]
        dis = "" if left > 0 else " disabled"
        no_total = "" if b["total"] > 0 else " disabled"
        bname = html_escape(b["filename"])
        uploaded = b["uploaded_at"].strftime("%Y-%m-%d %H:%M") if b["uploaded_at"] else "—"
        tag = "legacy" if b["id"] == 0 else str(b["id"])
        color = "#2dd4bf" if left else "#8b93a7"
        batch_rows += f"""
        <tr>
            <td class="batch-file">{bname}<div class="muted">batch: {html_escape(tag)}</div></td>
            <td>{uploaded}</td>
            <td>{b['total']}</td>
            <td>{b['pool']}</td>
            <td>{b['assigned_left']}</td>
            <td>{b['sent']}</td>
            <td><b style="color:{color};">{left}</b></td>
            <td class="actions">
                <button class="btn btn-sm btn-outline" onclick="exportBatch({b['id']}, 'all')"{no_total}>⬇ Export All</button>
                <button class="btn btn-sm btn-outline" onclick="exportBatch({b['id']}, 'left')"{dis}>⬇ Export Left</button>
                <button class="btn btn-sm btn-danger-outline" onclick="deleteBatch({b['id']}, 'left')"{dis}>🗑 Delete Left</button>
                <button class="btn btn-sm btn-delete" onclick="deleteBatch({b['id']}, 'all')"{no_total}>🗑 Delete File</button>
            </td>
        </tr>"""
        if b["pool"] > 0:
            batch_options.append((tag, f"{b['filename']} — {b['pool']} unassigned / {b['total']} total"))
    if not batch_rows:
        batch_rows = '<tr><td colspan="8" style="text-align:center; color:#8b93a7;">No data uploaded yet.</td></tr>'

    if batch_options:
        opt_parts = ['<option value="any">Any file — pool oldest first</option>']
        for i, (tag, label) in enumerate(batch_options):
            sel = " selected" if i == 0 else ""
            opt_parts.append(f'<option value="{tag}"{sel}>{html_escape(label)}</option>')
        batch_options_html = "".join(opt_parts)
    else:
        batch_options_html = '<option value="any">No unassigned data in pool</option>'

    batches_js = [{k: b[k] for k in ("id", "filename", "total", "pool", "assigned_left", "sent", "left")}
                  for b in batch_entries]
    batches_json = _js_json(batches_js)
    users_json = _js_json([u.username for u in users])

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
        "@@BATCH_OPTIONS@@": batch_options_html,
        "@@BATCH_ROWS@@": batch_rows,
        "@@BATCHES_JSON@@": batches_json,
        "@@USER_LIST_JSON@@": users_json,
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
    new_leads = []
    skipped_dup = skipped_invalid = 0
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
        new_leads.append(Lead(email=email, name=one_line(row.get("name", "")),
                              company=one_line(row.get("company", "")), uploaded_at=now))
    added = len(new_leads)
    clean_name = _clean_filename(file.filename or "upload")
    batch_id = None
    if added:
        batch = UploadBatch(filename=clean_name, uploaded_at=now, total_rows=len(rows),
                            skipped_duplicates=skipped_dup, skipped_invalid=skipped_invalid)
        session.add(batch)
        session.flush()
        batch_id = batch.id
        for lead in new_leads:
            lead.batch_id = batch_id
            session.add(lead)
    session.commit()
    remaining = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner.is_(None))).one() or 0)
    return {
        "message": f"Uploaded {added} leads from '{clean_name}' (duplicates: {skipped_dup}, invalid: {skipped_invalid}). Pool remaining: {remaining}",
        "added": added, "duplicates": skipped_dup, "invalid": skipped_invalid, "remaining": remaining,
        "batch_id": batch_id,
    }


@app.post("/admin/assign_data")
async def admin_assign_data(request: Request, session: Session = Depends(get_session)):
    """Assign leads from a chosen uploaded file to one or many users.

    New payload: {"batch_id": "<id>|legacy|any", "items": [{"username": "...", "count": 10}, ...]}
    Old payload {"username": "...", "count": 10} still works (batch any).
    """
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Invalid request")

    raw_items = data.get("items")
    if raw_items is None:
        raw_items = [{"username": data.get("username"), "count": data.get("count")}]
    if not isinstance(raw_items, list) or not raw_items:
        raise HTTPException(status_code=400, detail="Add at least one user row (user + quantity)")

    wanted: dict[str, int] = {}
    for item in raw_items:
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail="Invalid user row")
        try:
            uname = str(item.get("username") or "").strip()
            cnt = int(item.get("count") or 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid user row")
        if not uname or cnt < 1:
            raise HTTPException(status_code=400, detail="Har row me user select karo aur valid quantity (1+) daalo")
        wanted[uname] = wanted.get(uname, 0) + cnt

    users = {u.username: u for u in session.exec(select(User).where(User.username.in_(list(wanted)))).all()}
    missing = [u for u in wanted if u not in users]
    if missing:
        raise HTTPException(status_code=404, detail=f"User not found: {', '.join(missing)}")

    raw_batch = data.get("batch_id", "any")
    batch = None
    legacy_batch = False
    conds = [Lead.owner.is_(None)]
    batch_key = str(raw_batch).strip().lower() if raw_batch is not None else "any"
    if batch_key in ("", "any", "all"):
        source_label = "Any file (pool oldest first)"
    elif batch_key in ("legacy", "0"):
        legacy_batch = True
        conds.append(Lead.batch_id.is_(None))
        source_label = "Earlier uploads"
    else:
        try:
            bid = int(batch_key)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid source file selected")
        batch = session.get(UploadBatch, bid)
        if not batch:
            raise HTTPException(status_code=404, detail="Selected upload file not found")
        conds.append(Lead.batch_id == bid)
        source_label = batch.filename or f"Upload #{bid}"

    total_requested = sum(wanted.values())
    available = int(session.exec(select(func.count()).select_from(Lead).where(*conds)).one() or 0)
    if total_requested > available:
        raise HTTPException(
            status_code=400,
            detail=f"'{source_label}' me sirf {available} unassigned lead(s) available hain, requested {total_requested}.",
        )

    results = []
    try:
        for uname, cnt in wanted.items():
            leads = session.exec(select(Lead).where(*conds).order_by(Lead.id).limit(cnt)).all()
            if len(leads) < cnt:
                raise HTTPException(status_code=400, detail=f"Not enough leads left in '{source_label}' for {uname}")
            for lead in leads:
                lead.owner = uname
                lead.sent = False
                lead.sent_at = None
                session.add(lead)
            user = users[uname]
            user.refresh_pending = True
            session.add(user)
            session.flush()
            user_total = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner == uname)).one() or 0)
            results.append({"username": uname, "assigned": cnt, "user_total": user_total})
        session.commit()
    except HTTPException:
        session.rollback()
        raise

    pool_remaining = int(session.exec(select(func.count()).select_from(Lead).where(Lead.owner.is_(None))).one() or 0)
    batch_left = None
    if batch is not None:
        batch_left = int(session.exec(
            select(func.count()).select_from(Lead).where(Lead.owner.is_(None), Lead.batch_id == batch.id)
        ).one() or 0)
    elif legacy_batch:
        batch_left = int(session.exec(
            select(func.count()).select_from(Lead).where(Lead.owner.is_(None), Lead.batch_id.is_(None))
        ).one() or 0)
    summary = ", ".join(f"{r['username']} +{r['assigned']}" for r in results)
    message = f"Assigned {total_requested} lead(s) from '{source_label}' → {summary}. Pool remaining: {pool_remaining}."
    if batch_left is not None:
        message += f" File pool left: {batch_left}."
    return {
        "message": message,
        "assigned": total_requested,
        "results": results,
        "user_total": results[0]["user_total"] if len(results) == 1 else None,
        "pool_remaining": pool_remaining,
        "batch_left": batch_left,
    }


# --- Admin: export / delete uploaded files and user data ---
@app.get("/admin/export/batch/{batch_id}")
def admin_export_batch(batch_id: int, request: Request, scope: str = "all", session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    scope = (scope or "all").lower()
    if scope not in ("all", "left"):
        raise HTTPException(status_code=400, detail="scope must be 'all' or 'left'")
    batch = None
    if batch_id != 0:
        batch = session.get(UploadBatch, batch_id)
        if not batch:
            raise HTTPException(status_code=404, detail="Upload batch not found")
    stmt = select(*EXPORT_COLUMNS).where(_batch_condition(batch_id))
    if scope == "left":
        stmt = stmt.where(Lead.sent.is_(False))
    rows = session.exec(stmt.order_by(Lead.id)).all()
    batch_names = _batch_name_map(session)
    base = (batch.filename if batch is not None else "earlier_uploads") or "batch"
    stem = Path(base).stem or "batch"
    fname = f"batch{batch_id}_{stem}_{scope}.csv"
    return _export_response(rows, batch_names, fname, {"X-Export-Count": str(len(rows))})


@app.get("/admin/export/users")
def admin_export_users(request: Request, scope: str = "left", session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    names = [str(n).strip() for n in request.query_params.getlist("usernames") if str(n).strip()]
    names = list(dict.fromkeys(names))
    if not names:
        raise HTTPException(status_code=400, detail="Select at least one user")
    scope = (scope or "left").lower()
    if scope not in ("all", "left"):
        raise HTTPException(status_code=400, detail="scope must be 'all' or 'left'")
    stmt = select(*EXPORT_COLUMNS).where(Lead.owner.in_(names))
    if scope == "left":
        stmt = stmt.where(Lead.sent.is_(False))
    rows = session.exec(stmt.order_by(Lead.owner, Lead.id)).all()
    batch_names = _batch_name_map(session)
    ts = utcnow().strftime("%Y%m%d_%H%M%S")
    fname = f"user_data_{len(names)}_users_{scope}_{ts}.csv"
    return _export_response(rows, batch_names, fname, {"X-Export-Count": str(len(rows))})


@app.post("/admin/batches/delete/{batch_id}")
async def admin_delete_batch(batch_id: int, request: Request, session: Session = Depends(get_session)):
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    scope = "all"
    try:
        data = await request.json()
        if isinstance(data, dict):
            scope = str(data.get("scope") or "all").lower()
    except Exception:
        pass
    if scope not in ("all", "left"):
        raise HTTPException(status_code=400, detail="scope must be 'all' or 'left'")
    batch = None
    if batch_id != 0:
        batch = session.get(UploadBatch, batch_id)
        if not batch:
            raise HTTPException(status_code=404, detail="Upload batch not found")
    label = (batch.filename if batch is not None else "Earlier uploads") or f"Batch #{batch_id}"
    conds = [_batch_condition(batch_id)]
    if scope == "left":
        conds.append(Lead.sent.is_(False))
    delete_count = int(session.exec(select(func.count()).select_from(Lead).where(*conds)).one() or 0)
    owners = session.exec(select(Lead.owner).where(*conds, Lead.owner.is_not(None)).distinct()).all()
    if delete_count:
        session.execute(sa_delete(Lead).where(*conds))
    _notify_refresh(session, owners)
    if batch is not None:
        remaining = int(session.exec(select(func.count()).select_from(Lead).where(_batch_condition(batch_id))).one() or 0)
        if remaining == 0:
            session.delete(batch)
    else:
        remaining = int(session.exec(select(func.count()).select_from(Lead).where(_batch_condition(0))).one() or 0)
    session.commit()
    what = "leftover (unsent) lead(s)" if scope == "left" else "lead(s) (whole file)"
    return {
        "message": f"Deleted {delete_count} {what} from '{label}'. Remaining in this file: {remaining}.",
        "deleted": delete_count, "remaining": remaining,
    }


@app.post("/admin/users/delete_data")
async def admin_delete_user_data(request: Request, session: Session = Depends(get_session)):
    """Delete leads assigned to the selected users (not the user accounts)."""
    if not verify_admin_cookie(request):
        raise HTTPException(status_code=403)
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Invalid request")
    raw = data.get("usernames")
    if raw is None and data.get("username"):
        raw = [data.get("username")]
    if not isinstance(raw, list):
        raise HTTPException(status_code=400, detail="usernames must be a list")
    names = list(dict.fromkeys(str(n).strip() for n in raw if str(n or "").strip()))
    if not names:
        raise HTTPException(status_code=400, detail="Select at least one user")
    scope = str(data.get("scope") or "left").lower()
    if scope not in ("all", "left"):
        raise HTTPException(status_code=400, detail="scope must be 'all' or 'left'")

    existing = {u.username for u in session.exec(select(User).where(User.username.in_(names))).all()}
    if not existing:
        raise HTTPException(status_code=404, detail="Selected users not found")
    conds = [Lead.owner.in_(names)]
    if scope == "left":
        conds.append(Lead.sent.is_(False))
    delete_count = int(session.exec(select(func.count()).select_from(Lead).where(*conds)).one() or 0)
    if delete_count:
        session.execute(sa_delete(Lead).where(*conds))
    session.flush()
    _prune_empty_batches(session)
    _notify_refresh(session, existing)
    session.commit()
    shown = ", ".join(sorted(existing)[:6]) + ("..." if len(existing) > 6 else "")
    kind = "remaining (unsent) lead(s)" if scope == "left" else "lead(s) (sent + unsent)"
    return {
        "message": f"Deleted {delete_count} {kind} from {len(existing)} selected user(s): {shown}. User accounts are still active.",
        "deleted": delete_count, "users": sorted(existing),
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
