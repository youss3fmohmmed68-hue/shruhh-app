"""
Simple self-contained backend for the glass login page.
No external dependencies — uses only Python's standard library
(http.server, sqlite3, hashlib, secrets, smtplib) so `pip install` is
never needed.

Run it with:
    python3 server.py

Then open:
    http://localhost:8080

Endpoints:
    POST /api/signup            { name, email, password }  -> creates a user
    POST /api/login              { email, password }         -> logs in
    POST /api/google             { access_token }             -> verifies a
                                  Google OAuth access token server-side and
                                  creates/logs in that user
    GET  /api/me                                              -> current
                                  logged-in user (reads the session cookie)
    POST /api/logout                                          -> clears session

    POST /api/forgot/request    { email }                    -> emails a
                                  6-digit OTP code to that address
    POST /api/forgot/verify     { email, otp }                -> checks the
                                  code is correct and not expired
    POST /api/forgot/reset      { email, otp, new_password }  -> sets the
                                  new password (re-checks the OTP)
"""

import http.server
import socketserver
import sqlite3
import json
import hashlib
import secrets
import os
import time
import smtplib
from email.mime.text import MIMEText
import urllib.request
import urllib.parse
from http.cookies import SimpleCookie

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
PORT = 8080

# Must match the client_id used in login.html's Google Sign-In setup.
GOOGLE_CLIENT_ID = "553415041708-8ats8ulaa17jab9pqruhdsptg0jag6c5.apps.googleusercontent.com"

# ---------------------------------------------------------------------------
# ⚠️ REQUIRED for "Forgot Password" emails to actually send.
# Easiest option: a Gmail address + an "App Password" (NOT your normal
# Gmail password — Google blocks plain passwords for SMTP).
# How to get an App Password (takes ~2 minutes):
#   1. Turn on 2-Step Verification: https://myaccount.google.com/security
#   2. Go to https://myaccount.google.com/apppasswords
#   3. Create one for "Mail" -> copy the 16-character code below.
# You can swap SMTP_HOST/PORT for any other provider (Outlook, SendGrid,
# Mailtrap, your hosting's SMTP, etc.) the same way.
# ---------------------------------------------------------------------------
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "youss3fmohmmed68@gmail.com"        # <-- your sending email address
SMTP_PASSWORD = "gholxqgnozqbpncz"  # <-- Gmail App Password
SMTP_FROM_NAME = "My App"

OTP_TTL_SECONDS = 10 * 60   # codes expire after 10 minutes
OTP_MAX_ATTEMPTS = 5        # wrong-code attempts allowed before lockout

# In-memory session store: { session_id: user_id }
# In-memory OTP store: { email: {"otp", "expires", "attempts", "verified"} }
# (Fine for a demo / single-process server. Use Redis or a DB table for
#  production / multi-process deployments.)
SESSIONS = {}
OTP_STORE = {}


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT NOT NULL,
            email         TEXT NOT NULL UNIQUE,
            password_hash TEXT,
            salt          TEXT,
            google_id     TEXT,
            picture       TEXT,
            created_at    TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    conn.close()


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt_hex: str | None = None):
    salt_hex = salt_hex or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
    )
    return digest.hex(), salt_hex


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    candidate, _ = hash_password(password, salt_hex)
    return secrets.compare_digest(candidate, expected_hash_hex)


def get_user_by_email(email: str):
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    return row


def get_user_by_id(user_id: int):
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row


def create_user(name, email, password=None, google_id=None, picture=None):
    pw_hash, salt = (hash_password(password) if password else (None, None))
    conn = db()
    conn.execute(
        "INSERT INTO users (name, email, password_hash, salt, google_id, picture) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (name, email, pw_hash, salt, google_id, picture),
    )
    conn.commit()
    user_id = conn.execute(
        "SELECT id FROM users WHERE email = ?", (email,)
    ).fetchone()[0]
    conn.close()
    return user_id


def create_session(user_id: int) -> str:
    sid = secrets.token_hex(24)
    SESSIONS[sid] = user_id
    return sid


def public_user(row) -> dict:
    return {"name": row["name"], "email": row["email"], "picture": row["picture"]}


# ---------------------------------------------------------------------------
# Google token verification (server-side — more trustworthy than trusting
# whatever the browser claims about itself)
# ---------------------------------------------------------------------------

def verify_google_access_token(access_token: str) -> dict:
    # 1) Confirm the token was actually issued for OUR app.
    tokeninfo_url = (
        "https://www.googleapis.com/oauth2/v3/tokeninfo?access_token="
        + urllib.parse.quote(access_token)
    )
    with urllib.request.urlopen(tokeninfo_url, timeout=5) as resp:
        info = json.loads(resp.read().decode())

    if info.get("aud") != GOOGLE_CLIENT_ID:
        raise ValueError("Token was not issued for this app (audience mismatch).")

    # 2) Fetch the actual profile.
    userinfo_req = urllib.request.Request(
        "https://www.googleapis.com/oauth2/v3/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    with urllib.request.urlopen(userinfo_req, timeout=5) as resp:
        profile = json.loads(resp.read().decode())

    return profile


# ---------------------------------------------------------------------------
# Forgot-password: OTP generation + sending a real email via SMTP
# ---------------------------------------------------------------------------

def generate_otp() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(6))


def send_otp_email(to_email: str, otp: str):
    subject = "Your password reset code"
    body = (
        f"Your verification code is: {otp}\n\n"
        f"It expires in {OTP_TTL_SECONDS // 60} minutes. "
        f"If you didn't request this, you can ignore this email."
    )
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = f"{SMTP_FROM_NAME} <{SMTP_USER}>"
    msg["To"] = to_email

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASSWORD)
        server.sendmail(SMTP_USER, [to_email], msg.as_string())


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    # -- helpers -------------------------------------------------------

    def _send_json(self, status: int, payload: dict, set_cookie: str | None = None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            return {}

    def _session_id(self):
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        cookie = SimpleCookie(cookie_header)
        morsel = cookie.get("session")
        return morsel.value if morsel else None

    def _current_user(self):
        sid = self._session_id()
        if not sid or sid not in SESSIONS:
            return None
        return get_user_by_id(SESSIONS[sid])

    @staticmethod
    def _session_cookie(sid: str) -> str:
        # HttpOnly so client-side JS can't read/steal it.
        # SameSite=Lax keeps it simple for local/same-origin use.
        return f"session={sid}; HttpOnly; Path=/; SameSite=Lax"

    # -- routes ----------------------------------------------------------

    def do_GET(self):
        if self.path == "/":
            self.path = "/login.html"
        if self.path == "/api/me":
            user = self._current_user()
            if user:
                return self._send_json(200, {"ok": True, "user": public_user(user)})
            return self._send_json(401, {"ok": False})
        return super().do_GET()

    def do_POST(self):
        if self.path == "/api/signup":
            return self._handle_signup()
        if self.path == "/api/login":
            return self._handle_login()
        if self.path == "/api/google":
            return self._handle_google()
        if self.path == "/api/logout":
            return self._handle_logout()
        if self.path == "/api/forgot/request":
            return self._handle_forgot_request()
        if self.path == "/api/forgot/verify":
            return self._handle_forgot_verify()
        if self.path == "/api/forgot/reset":
            return self._handle_forgot_reset()
        return self._send_json(404, {"ok": False, "error": "Not found."})

    # -- handlers ----------------------------------------------------------

    def _handle_signup(self):
        data = self._read_json()
        name = (data.get("name") or "").strip()
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""

        if not name or not email or not password:
            return self._send_json(400, {"ok": False, "error": "All fields are required."})
        if len(password) < 6:
            return self._send_json(400, {"ok": False, "error": "Password must be at least 6 characters."})
        if get_user_by_email(email):
            return self._send_json(409, {"ok": False, "error": "An account with this email already exists."})

        user_id = create_user(name, email, password=password)
        sid = create_session(user_id)
        row = get_user_by_id(user_id)
        self._send_json(200, {"ok": True, "user": public_user(row)}, self._session_cookie(sid))

    def _handle_login(self):
        data = self._read_json()
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""

        row = get_user_by_email(email)
        if not row or not row["password_hash"] or not verify_password(password, row["salt"], row["password_hash"]):
            return self._send_json(401, {"ok": False, "error": "Invalid email or password."})

        sid = create_session(row["id"])
        self._send_json(200, {"ok": True, "user": public_user(row)}, self._session_cookie(sid))

    def _handle_google(self):
        data = self._read_json()
        access_token = data.get("access_token")
        if not access_token:
            return self._send_json(400, {"ok": False, "error": "Missing access token."})

        try:
            profile = verify_google_access_token(access_token)
        except Exception:
            return self._send_json(401, {"ok": False, "error": "Could not verify Google token."})

        email = (profile.get("email") or "").lower()
        if not email:
            return self._send_json(400, {"ok": False, "error": "Google account has no email."})

        row = get_user_by_email(email)
        if row:
            user_id = row["id"]
        else:
            user_id = create_user(
                profile.get("name") or email,
                email,
                google_id=profile.get("sub"),
                picture=profile.get("picture"),
            )

        sid = create_session(user_id)
        row = get_user_by_id(user_id)
        self._send_json(200, {"ok": True, "user": public_user(row)}, self._session_cookie(sid))

    def _handle_logout(self):
        sid = self._session_id()
        if sid:
            SESSIONS.pop(sid, None)
        self._send_json(200, {"ok": True}, "session=; Path=/; Max-Age=0")

    def _handle_forgot_request(self):
        data = self._read_json()
        email = (data.get("email") or "").strip().lower()
        if not email:
            return self._send_json(400, {"ok": False, "error": "Email is required."})

        if not get_user_by_email(email):
            return self._send_json(404, {"ok": False, "error": "No account found with this email."})

        otp = generate_otp()
        OTP_STORE[email] = {
            "otp": otp,
            "expires": time.time() + OTP_TTL_SECONDS,
            "attempts": 0,
            "verified": False,
        }
        # Dev convenience: print the code to the terminal too, so you can
        # test the flow before SMTP is configured. Remove this print for
        # real deployments.
        print(f"[DEV] OTP for {email}: {otp}")

        try:
            send_otp_email(email, otp)
        except Exception as exc:
            print("Failed to send OTP email:", exc)
            return self._send_json(500, {
                "ok": False,
                "error": "Could not send the email. Set real SMTP_USER / SMTP_PASSWORD in server.py.",
            })

        self._send_json(200, {"ok": True, "message": "Code sent."})

    def _handle_forgot_verify(self):
        data = self._read_json()
        email = (data.get("email") or "").strip().lower()
        otp = (data.get("otp") or "").strip()

        entry = OTP_STORE.get(email)
        if not entry:
            return self._send_json(400, {"ok": False, "error": "Please request a new code."})
        if time.time() > entry["expires"]:
            OTP_STORE.pop(email, None)
            return self._send_json(400, {"ok": False, "error": "Code expired. Please request a new one."})

        entry["attempts"] += 1
        if entry["attempts"] > OTP_MAX_ATTEMPTS:
            OTP_STORE.pop(email, None)
            return self._send_json(429, {"ok": False, "error": "Too many attempts. Please request a new code."})

        if not secrets.compare_digest(otp, entry["otp"]):
            return self._send_json(400, {"ok": False, "error": "Incorrect code."})

        entry["verified"] = True
        self._send_json(200, {"ok": True})

    def _handle_forgot_reset(self):
        data = self._read_json()
        email = (data.get("email") or "").strip().lower()
        otp = (data.get("otp") or "").strip()
        new_password = data.get("new_password") or ""

        entry = OTP_STORE.get(email)
        if not entry or not entry.get("verified"):
            return self._send_json(400, {"ok": False, "error": "Please verify the code first."})
        if time.time() > entry["expires"]:
            OTP_STORE.pop(email, None)
            return self._send_json(400, {"ok": False, "error": "Code expired. Please request a new one."})
        if not secrets.compare_digest(otp, entry["otp"]):
            return self._send_json(400, {"ok": False, "error": "Incorrect code."})
        if len(new_password) < 6:
            return self._send_json(400, {"ok": False, "error": "Password must be at least 6 characters."})

        row = get_user_by_email(email)
        if not row:
            return self._send_json(404, {"ok": False, "error": "Account not found."})

        pw_hash, salt = hash_password(new_password)
        conn = db()
        conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE email = ?", (pw_hash, salt, email))
        conn.commit()
        conn.close()

        OTP_STORE.pop(email, None)
        self._send_json(200, {"ok": True})

    # quieter logs
    def log_message(self, fmt, *args):
        print("[server]", fmt % args)


if __name__ == "__main__":
    init_db()
    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        print(f"Running at http://localhost:{PORT}  (DB: {DB_PATH})")
        httpd.serve_forever()