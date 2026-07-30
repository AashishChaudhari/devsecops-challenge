from mailer import send_password_reset_email
from contextvars import ContextVar
from system_metrics import get_system_metrics, get_db_metrics
from collections import deque
from password_validator import validate_password_strength
from middleware import SecurityHeadersMiddleware
from datetime import datetime, timezone
from werkzeug.middleware.proxy_fix import ProxyFix
from database import init_db, get_db
import uuid
import re
import secrets
import os
import bcrypt
import hashlib
import pyotp
import qrcode
import io
import base64
from flask_limiter.errors import RateLimitExceeded
from datetime import timedelta
from markupsafe import escape
from flask import Flask, request, jsonify, session, redirect, url_for
from flask_limiter.util import get_remote_address
from flask_limiter import Limiter
from logger import setup_logging, get_logger
from config import get_config
from flask_wtf.csrf import CSRFProtect, generate_csrf
from notifications import alert_failed_login, alert_account_deleted, alert_new_registration, alert_rate_limit_hit
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
app.config.from_object(get_config())
app.secret_key = app.config["SECRET_KEY"]
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
    days=app.config["PERMANENT_SESSION_LIFETIME_DAYS"])
setup_logging()
log = get_logger(__name__)
# In-memory request tracking (last 1000 requests)
request_log = deque(maxlen=1000)
error_log = deque(maxlen=100)
request_id_var = ContextVar("request_id", default="")


def log_activity(user_id, event, ip=None, user_agent=None):
    """Log user activity to the database."""
    try:
        with get_db() as conn:
            conn.execute(
                """INSERT INTO activity_log (user_id, event, ip_address, user_agent)
                   VALUES (?, ?, ?, ?)""", (user_id, event, ip, user_agent))
    except Exception as e:
        log.error("activity_log_failed", error=str(e))


def admin_required(f):
    """Decorator that requires admin role."""
    from functools import wraps

    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login_page"))
        with get_db() as conn:
            row = conn.execute(
                "SELECT is_admin FROM users WHERE id = ?",
                (session["user_id"],)
            ).fetchone()
        if not row or not row["is_admin"]:
            log.warning("unauthorized_admin_access",
                        user_id=session["user_id"],
                        ip=request.remote_addr
                        )
            return {"error": "Admin access required"}, 403
        return f(*args, **kwargs)
    return decorated_function


app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.wsgi_app = SecurityHeadersMiddleware(app.wsgi_app)
csrf = CSRFProtect(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)


@app.before_request
def before_each_request():
    # Generate unique request ID
    req_id = str(uuid.uuid4())[:8]
    request_id_var.set(req_id)

    # Session expiry check
    if "user_id" in session:
        last_active = session.get("last_active")
        now = datetime.now(timezone.utc).isoformat()
        if last_active:
            last_active_dt = datetime.fromisoformat(last_active)
            if (datetime.now(timezone.utc) - last_active_dt).days >= 30:
                session.clear()
                return redirect(url_for("login_page"))
        session["last_active"] = now


@app.after_request
def apply_security_headers(response):
    req_id = request_id_var.get()
    response.headers["X-Request-ID"] = req_id

    if request.path != "/health" and request.path != "/admin/system/metrics":
        log.info("request",
                 request_id=req_id,
                 method=request.method,
                 path=request.path,
                 status=response.status_code,
                 ip=request.remote_addr
                 )
        request_log.append({
            "request_id": req_id,
            "method": request.method,
            "path": request.path,
            "status": response.status_code,
            "ip": request.remote_addr,
            "time": datetime.now(timezone.utc).isoformat()
        })
        if response.status_code >= 500:
            error_log.append({
                "request_id": req_id,
                "method": request.method,
                "path": request.path,
                "status": response.status_code,
                "ip": request.remote_addr,
                "time": datetime.now(timezone.utc).isoformat()
            })
    return response


@app.route("/")
def home():
    return "Hello from my DevSecOps app! Now live on AWS EC2!"


@app.route("/health")
@limiter.exempt
def health():
    checks = {}
    overall = "ok"

    # Check database
    try:
        with get_db() as conn:
            conn.execute("SELECT 1").fetchone()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {str(e)}"
        overall = "degraded"

    # Check disk space
    try:
        import psutil
        disk = psutil.disk_usage("/")
        if disk.percent > 90:
            checks["disk"] = f"warning: {disk.percent}% used"
            overall = "degraded"
        else:
            checks["disk"] = f"ok ({disk.percent}% used)"
    except Exception:
        checks["disk"] = "unknown"

    # Check memory
    try:
        import psutil
        memory = psutil.virtual_memory()
        if memory.percent > 90:
            checks["memory"] = f"warning: {memory.percent}% used"
            overall = "degraded"
        else:
            checks["memory"] = f"ok ({memory.percent}% used)"
    except Exception:
        checks["memory"] = "unknown"

    status_code = 200 if overall == "ok" else 503
    return {
        "status": overall,
        "checks": checks,
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }, status_code


@app.route("/register", methods=["GET"])
@limiter.limit("10 per hour")
def register_page():
    token = generate_csrf()
    return f"""
    <html>
    <head><title>Register</title></head>
    <body style="font-family: sans-serif; max-width: 400px; margin: 80px auto;">
        <h2>Create an account</h2>
        <form action="/register" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Username:</label><br>
            <input type="text" name="username" required minlength="3" maxlength="30"><br><br>
            <label>Password:</label><br>
            <input type="password" name="password" required minlength="8"><br><br>
            <label>Confirm password:</label><br>
            <input type="password" name="confirm_password" required minlength="8"><br><br>
            <button type="submit">Register</button>
        </form>
        <p>Already have an account? <a href="/login-page">Log in</a></p>
    </body>
    </html>
    """


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not username or not password:
        log.warning("registration_failed",
                    reason="missing_fields",
                    ip=request.remote_addr
                    )
        return {"error": "Username and password are required"}, 400

    if len(username) < 3 or len(username) > 30:
        log.warning("registration_failed",
                    reason="invalid_username_length",
                    username=username,
                    ip=request.remote_addr
                    )
        return {"error": "Username must be between 3 and 30 characters"}, 400

    if not re.match(r'^[a-zA-Z0-9_.-]+$', username):
        log.warning("registration_failed",
                    reason="invalid_username_format",
                    username=username,
                    ip=request.remote_addr
                    )
        return {
            "error": "Username can only contain letters, numbers, underscores, dots and hyphens"}, 400

    is_valid, errors = validate_password_strength(password)
    if not is_valid:
        log.warning("registration_failed",
                    reason="weak_password",
                    username=username,
                    ip=request.remote_addr
                    )
        return {"error": errors[0], "all_errors": errors}, 400

    if password != confirm_password:
        log.warning("registration_failed",
                    reason="password_mismatch",
                    username=username,
                    ip=request.remote_addr
                    )
        return {"error": "Passwords do not match"}, 400

    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
        log.info("registration_success",
                 username=username,
                 ip=request.remote_addr
                 )
        alert_new_registration(username, request.remote_addr)
        return {
            "message": f"Account created successfully! Welcome, {
                escape(username)}"}, 201

    except Exception as e:
        if "UNIQUE constraint failed" in str(e):
            log.warning("registration_failed",
                        reason="username_taken",
                        username=username,
                        ip=request.remote_addr
                        )
            return {"error": "Username already taken"}, 409
        log.error("registration_error",
                  username=username,
                  error=str(e),
                  ip=request.remote_addr
                  )
        return {"error": "Registration failed"}, 500


@app.route("/login-page")
def login_page():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    token = generate_csrf()
    return f"""
    <html>
    <head><title>Login</title></head>
    <body style="font-family: sans-serif; max-width: 400px; margin: 80px auto;">
        <h2>Login</h2>
        <form action="/login" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Username:</label><br>
            <input type="text" name="username" required><br><br>
            <label>Password:</label><br>
            <input type="password" name="password" required><br><br>
            <label>
                <input type="checkbox" name="remember_me" value="1">
                Remember me for 30 days
            </label><br><br>
            <button type="submit">Log in</button>
        </form>
        <p>Don't have an account? <a href="/register">Register</a></p>
    	<p><a href="/forgot-password" style="color:#999;font-size:13px">Forgot your password?</a></p>
    </body>
    </html>
    """


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    remember_me = request.form.get("remember_me") == "1"

    if not username or not password:
        return {"error": "Username and password are required"}, 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    if row and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"]):

        # Check if 2FA is enabled
        with get_db() as conn:
            user_2fa = conn.execute(
                "SELECT totp_enabled FROM users WHERE id = ?",
                (row["id"],)
            ).fetchone()

        if user_2fa and user_2fa["totp_enabled"]:
            session["2fa_user_id"] = row["id"]
            session["2fa_username"] = username
            session["2fa_remember_me"] = remember_me
            return redirect(url_for("two_fa_challenge"))

        session.clear()
        session["user_id"] = row["id"]
        session["username"] = username
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?",
                (datetime.now(timezone.utc).isoformat(), row["id"])
            )
        log.info("login_success",
                 username=username,
                 ip=request.remote_addr,
                 remember_me=remember_me
                 )
        log_activity(
            row["id"],
            "login_success",
            ip=request.remote_addr,
            user_agent=request.headers.get("User-Agent", "")
        )
        if remember_me:
            session.permanent = True
        else:
            session.permanent = False
        return redirect(url_for("dashboard"))

    log.warning("login_failed",
                username=username,
                ip=request.remote_addr,
                user_agent=request.headers.get("User-Agent", "unknown")
                )
    alert_failed_login(username, request.remote_addr, 1)
    with get_db() as conn:
        failed_row = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if failed_row:
            log_activity(
                failed_row["id"],
                "login_failed",
                ip=request.remote_addr)
    return {"error": "Invalid username or password"}, 401


@app.errorhandler(RateLimitExceeded)
def handle_rate_limit(e):
    alert_rate_limit_hit(request.remote_addr, request.path)
    return {
        "error": "Too many requests. Please slow down and try again later.",
        "retry_after": str(e.description)
    }, 429


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login_page"))

    with get_db() as conn:
        user = conn.execute(
            "SELECT username, is_admin, totp_enabled FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()
    username = escape(user["username"])
    is_admin = user["is_admin"]
    totp_enabled = user["totp_enabled"]
    last_active = session.get("last_active", "Unknown")
    session_type = "Persistent (30 days)" if session.permanent else "Session only"
    admin_link = '<p><a href="/admin">Admin dashboard</a></p>' if is_admin else ""
    twofa_link = '<p>Two-factor auth: Enabled — <a href="/2fa/disable-page">Disable</a></p>' if totp_enabled else '<p>Two-factor auth: Not enabled — <a href="/2fa/setup">Enable 2FA</a></p>'

    return f"""
    <html>
    <head><title>Dashboard</title></head>
    <body style="font-family: sans-serif; max-width: 400px; margin: 80px auto;">
        <h2>Welcome, {username}!</h2>
        <p>You are logged in.</p>
        <p>User ID: {session['user_id']}</p>
        <p>Session type: {session_type}</p>
        <p>Last active: {last_active}</p>
        {admin_link}
        <p><a href="/notes">My notes</a></p>
        <p><a href="/change-password">Change password</a></p>
        <p><a href="/api/profile">View profile (JSON)</a></p>
        {twofa_link}
        <p><a href="/delete-account-page">Delete account</a></p>
        <a href="/logout">Log out</a>
    </body>
    </html>
    """


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/change-password", methods=["GET"])
def change_password_page():
    if "user_id" not in session:
        return redirect(url_for("login_page"))
    token = generate_csrf()
    return f"""
    <html>
    <head><title>Change Password</title></head>
    <body style="font-family: sans-serif; max-width: 400px; margin: 80px auto;">
        <h2>Change Password</h2>
        <form action="/change-password" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Current password:</label><br>
            <input type="password" name="current_password" required><br><br>
            <label>New password:</label><br>
            <input type="password" name="new_password" required minlength="8"><br><br>
            <label>Confirm new password:</label><br>
            <input type="password" name="confirm_password" required minlength="8"><br><br>
            <button type="submit">Change Password</button>
        </form>
        <p><a href="/dashboard">Back to dashboard</a></p>
    </body>
    </html>
    """


@app.route("/change-password", methods=["POST"])
@limiter.limit("5 per hour")
def change_password():
    if "user_id" not in session:
        return {"error": "Not logged in"}, 401

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not current_password or not new_password:
        return {"error": "All fields are required"}, 400

    is_valid, errors = validate_password_strength(new_password)
    if not is_valid:
        return {"error": errors[0], "all_errors": errors}, 400

    if new_password != confirm_password:
        return {"error": "New passwords do not match"}, 400

    if current_password == new_password:
        return {"error": "New password must be different from current password"}, 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if not row or not bcrypt.checkpw(
            current_password.encode("utf-8"), row["password_hash"]):
        return {"error": "Current password is incorrect"}, 401

    new_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, session["user_id"])
        )

    log.info("password_changed",
             user_id=session["user_id"],
             ip=request.remote_addr
             )
    log_activity(
        session["user_id"],
        "password_changed",
        ip=request.remote_addr
    )
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/api/profile", methods=["GET"])
@csrf.exempt
def api_profile():
    # Accept either session or API key
    user_row = get_api_key_user(request)
    if user_row:
        user_id = user_row["id"]
    elif "user_id" in session:
        user_id = session["user_id"]
    else:
        return {"error": "Authentication required"}, 401

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, email, bio, created_at, last_login FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    if not row:
        return {"error": "User not found"}, 404

    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "bio": row["bio"],
        "created_at": row["created_at"],
        "last_login": row["last_login"]
    }, 200


@app.route("/api/profile", methods=["PUT"])
@csrf.exempt
@limiter.limit("10 per hour")
def api_update_profile():
    if "user_id" not in session:
        return {"error": "Authentication required"}, 401

    data = request.get_json()

    if not data:
        return {"error": "Request body must be JSON"}, 400

    email = data.get("email", "").strip()
    bio = data.get("bio", "").strip()

    if email and ("@" not in email or "." not in email.split("@")[-1]):
        return {"error": "Invalid email format"}, 400

    if len(bio) > 200:
        return {"error": "Bio must be 200 characters or less"}, 400

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET email = ?, bio = ? WHERE id = ?",
            (email or None, bio, session["user_id"])
        )

    return {"message": "Profile updated successfully"}, 200


@app.route("/delete-account-page")
def delete_account_page():
    if "user_id" not in session:
        return redirect(url_for("login_page"))
    token = generate_csrf()
    return f"""
    <html>
    <head><title>Delete Account</title></head>
    <body style="font-family: sans-serif; max-width: 400px; margin: 80px auto;">
        <h2>Delete Account</h2>
        <p style="color: red;">This action is permanent and cannot be undone.</p>
        <form action="/delete-account" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Enter your password to confirm:</label><br>
            <input type="password" name="password" required><br><br>
            <button type="submit" style="background: red; color: white; padding: 8px 16px;">
                Delete my account
            </button>
        </form>
        <p><a href="/dashboard">Cancel</a></p>
    </body>
    </html>
    """


@app.route("/delete-account", methods=["POST"])
@limiter.limit("3 per hour")
def delete_account():
    if "user_id" not in session:
        return {"error": "Not logged in"}, 401

    password = request.form.get("password", "")

    if not password:
        return {"error": "Password required to delete account"}, 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if not row or not bcrypt.checkpw(
            password.encode("utf-8"), row["password_hash"]):
        return {"error": "Incorrect password"}, 401

    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (session["user_id"],))

    log.info("account_deleted",
             user_id=session["user_id"],
             ip=request.remote_addr
             )
    alert_account_deleted(session["user_id"], request.remote_addr)

    log_activity(
        session["user_id"],
        "password_changed",
        ip=request.remote_addr
    )
    session.clear()
    return {"message": "Account deleted successfully"}, 200


@app.route("/api/stats")
@csrf.exempt
def api_stats():
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"total_users": count}, 200


def hash_api_key(key):
    """Hash an API key for storage."""
    return hashlib.sha256(key.encode()).hexdigest()


def get_api_key_user(request):
    """Extract and validate API key from request headers."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    key = auth_header[7:]  # Strip "Bearer "
    key_hash = hash_api_key(key)
    with get_db() as conn:
        row = conn.execute(
            """SELECT u.id, u.username FROM users u
               JOIN api_keys ak ON u.id = ak.user_id
               WHERE ak.key_hash = ?""",
            (key_hash,)
        ).fetchone()
        if row:
            # Update last_used timestamp
            conn.execute(
                "UPDATE api_keys SET last_used = ? WHERE key_hash = ?",
                (datetime.now(timezone.utc).isoformat(), key_hash)
            )
    return row


@app.route("/api/keys", methods=["GET"])
@csrf.exempt
def list_api_keys():
    if "user_id" not in session:
        return {"error": "Authentication required"}, 401
    with get_db() as conn:
        keys = conn.execute(
            "SELECT id, name, created_at, last_used FROM api_keys WHERE user_id = ?",
            (session["user_id"],)
        ).fetchall()
    return {
        "keys": [
            {
                "id": row["id"],
                "name": row["name"],
                "created_at": row["created_at"],
                "last_used": row["last_used"]
            }
            for row in keys
        ]
    }, 200


@app.route("/api/keys", methods=["POST"])
@csrf.exempt
@limiter.limit("10 per hour")
def create_api_key():
    if "user_id" not in session:
        return {"error": "Authentication required"}, 401

    data = request.get_json()
    if not data:
        return {"error": "Request body must be JSON"}, 400

    name = data.get("name", "").strip()
    if not name:
        return {"error": "Key name is required"}, 400

    if len(name) > 50:
        return {"error": "Key name must be 50 characters or less"}, 400

    # Generate a secure random API key
    raw_key = f"dso_{secrets.token_urlsafe(32)}"
    key_hash = hash_api_key(raw_key)

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO api_keys (user_id, key_hash, name) VALUES (?, ?, ?)",
                (session["user_id"], key_hash, name)
            )
        log.info("api_key_created",
                 user_id=session["user_id"],
                 key_name=name,
                 ip=request.remote_addr
                 )
        return {
            "message": "API key created successfully",
            "key": raw_key,
            "name": name,
            "warning": "Save this key now — it will never be shown again"
        }, 201
    except Exception as e:
        return {"error": "Failed to create API key"}, 500


@app.route("/api/keys/<int:key_id>", methods=["DELETE"])
@csrf.exempt
def delete_api_key(key_id):
    if "user_id" not in session:
        return {"error": "Authentication required"}, 401

    with get_db() as conn:
        row = conn.execute(
            "SELECT user_id FROM api_keys WHERE id = ?",
            (key_id,)
        ).fetchone()

    if not row:
        return {"error": "Key not found"}, 404

    if row["user_id"] != session["user_id"]:
        return {"error": "Not authorized"}, 403

    with get_db() as conn:
        conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))

    log.info("api_key_deleted",
             user_id=session["user_id"],
             key_id=key_id,
             ip=request.remote_addr
             )
    return {"message": "API key deleted"}, 200


@app.route("/api/docs")
@csrf.exempt
def api_docs():
    accept = request.headers.get("Accept", "")

    endpoints = [
        {"method": "GET", "path": "/health", "auth": "None",
            "description": "Health check", "rate_limit": "—"},
        {"method": "GET", "path": "/api/docs", "auth": "None",
            "description": "This documentation", "rate_limit": "—"},
        {"method": "GET", "path": "/api/stats", "auth": "None",
            "description": "Total user count", "rate_limit": "—"},
        {"method": "GET",
         "path": "/api/profile",
         "auth": "Session or API key",
         "description": "Get your profile",
         "rate_limit": "—"},
        {"method": "PUT", "path": "/api/profile", "auth": "Session or API key",
            "description": "Update your profile", "rate_limit": "10/hour"},
        {"method": "GET", "path": "/api/keys", "auth": "Session",
            "description": "List your API keys", "rate_limit": "—"},
        {"method": "POST", "path": "/api/keys", "auth": "Session",
            "description": "Create an API key", "rate_limit": "10/hour"},
        {"method": "DELETE", "path": "/api/keys/<id>", "auth": "Session",
            "description": "Delete an API key", "rate_limit": "—"},
    ]

    if "application/json" in accept or "json" in accept:
        return {
            "title": "DevSecOps Challenge API",
            "version": "1.0.0",
            "authentication": {
                "session": "Login via /login-page",
                "api_key": "Authorization: Bearer dso_YOUR_KEY"
            },
            "endpoints": endpoints
        }, 200

    rows = ""
    for ep in endpoints:
        method_color = {
            "GET": "#61affe",
            "POST": "#49cc90",
            "PUT": "#fca130",
            "DELETE": "#f93e3e"
        }.get(ep["method"], "#ccc")

        rows += f"""
        <tr>
            <td><span style="background:{method_color};color:white;padding:3px 8px;border-radius:4px;font-weight:bold;font-size:12px">{ep['method']}</span></td>
            <td><code>{ep['path']}</code></td>
            <td>{ep['auth']}</td>
            <td>{ep['description']}</td>
            <td>{ep['rate_limit']}</td>
        </tr>"""

    return f"""
    <html>
    <head>
        <title>API Documentation</title>
        <style>
            body {{ font-family: sans-serif; max-width: 900px; margin: 40px auto; padding: 0 20px; color: #333; }}
            h1 {{ color: #2d2d2d; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
            th {{ background: #f5f5f5; padding: 10px; text-align: left; border-bottom: 2px solid #ddd; }}
            td {{ padding: 10px; border-bottom: 1px solid #eee; vertical-align: middle; }}
            code {{ background: #f5f5f5; padding: 2px 6px; border-radius: 4px; font-size: 13px; }}
            .auth-box {{ background: #f9f9f9; border-left: 4px solid #61affe; padding: 16px; margin: 20px 0; border-radius: 4px; }}
        </style>
    </head>
    <body>
        <h1>DevSecOps Challenge API <small style="font-size:14px;color:#999">v1.0.0</small></h1>
        <p>Base URL: <code>{request.host_url.rstrip('/')}</code></p>

        <div class="auth-box">
            <strong>Authentication:</strong><br>
            Session: Login via <code>/login-page</code><br>
            API Key: <code>Authorization: Bearer dso_YOUR_KEY</code>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Method</th>
                    <th>Endpoint</th>
                    <th>Auth</th>
                    <th>Description</th>
                    <th>Rate limit</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>

        <p style="margin-top:40px;color:#999;font-size:13px">
            Built as part of <a href="https://twitter.com/hashtag/60DaysOfLearning2026">#60DaysOfLearning2026</a>
        </p>
    </body>
    </html>
    """, 200


@app.route("/api/activity")
@csrf.exempt
def api_activity():
    user_row = get_api_key_user(request)
    if user_row:
        user_id = user_row["id"]
    elif "user_id" in session:
        user_id = session["user_id"]
    else:
        return {"error": "Authentication required"}, 401

    with get_db() as conn:
        events = conn.execute(
            """SELECT event, ip_address, user_agent, created_at
               FROM activity_log
               WHERE user_id = ?
               ORDER BY created_at DESC
               LIMIT 50""",
            (user_id,)
        ).fetchall()

    return {
        "activity": [
            {
                "event": row["event"],
                "ip_address": row["ip_address"],
                "user_agent": row["user_agent"],
                "created_at": row["created_at"]
            }
            for row in events
        ]
    }, 200


@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE is_admin = 1").fetchone()[0]
        recent_users = conn.execute(
            """SELECT id, username, email, is_admin, created_at, last_login
               FROM users ORDER BY created_at DESC LIMIT 10"""
        ).fetchall()
        recent_activity = conn.execute(
            """SELECT a.event, a.ip_address, a.created_at, u.username
               FROM activity_log a
               JOIN users u ON a.user_id = u.id
               ORDER BY a.created_at DESC LIMIT 20"""
        ).fetchall()
        total_api_keys = conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0]
        total_activity = conn.execute(
            "SELECT COUNT(*) FROM activity_log").fetchone()[0]

    users_html = ""
    for u in recent_users:
        admin_badge = '<span style="background:#e74c3c;color:white;padding:2px 6px;border-radius:4px;font-size:11px">ADMIN</span>' if u[
            "is_admin"] else ""
        users_html += f"""
        <tr>
            <td>{u['id']}</td>
            <td>{escape(u['username'])} {admin_badge}</td>
            <td>{u['email'] or '—'}</td>
            <td>{u['created_at']}</td>
            <td>{u['last_login'] or 'Never'}</td>
            <td>
                <a href="/admin/users/{u['id']}/toggle-admin"
                   style="color:#e74c3c;font-size:12px">
                   {'Revoke admin' if u['is_admin'] else 'Make admin'}
                </a>
            </td>
        </tr>"""

    activity_html = ""
    for a in recent_activity:
        color = {
            "login_success": "#27ae60",
            "login_failed": "#e74c3c",
            "password_changed": "#f39c12",
            "account_deleted": "#e74c3c",
            "registration_success": "#2980b9"
        }.get(a["event"], "#666")
        activity_html += f"""
        <tr>
            <td><span style="color:{color}">{a['event']}</span></td>
            <td>{escape(a['username'])}</td>
            <td>{a['ip_address'] or '—'}</td>
            <td>{a['created_at']}</td>
        </tr>"""

    return f"""
    <html>
    <head>
        <title>Admin Dashboard</title>
        <style>
            body {{ font-family: sans-serif; max-width: 1000px; margin: 40px auto; padding: 0 20px; color: #333; }}
            h1, h2 {{ color: #2d2d2d; }}
            .stats {{ display: flex; gap: 20px; margin: 20px 0; }}
            .stat-box {{ background: #f5f5f5; border-radius: 8px; padding: 20px; flex: 1; text-align: center; }}
            .stat-number {{ font-size: 32px; font-weight: bold; color: #2980b9; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
            th {{ background: #f5f5f5; padding: 8px; text-align: left; border-bottom: 2px solid #ddd; font-size: 13px; }}
            td {{ padding: 8px; border-bottom: 1px solid #eee; font-size: 13px; }}
            a {{ color: #2980b9; text-decoration: none; }}
            .nav {{ margin-bottom: 20px; }}
        </style>
    </head>
    <body>
        <div class="nav">
            <a href="/dashboard">← Back to dashboard</a>
            <span style="margin: 0 10px">|</span>
            <strong>Admin Dashboard</strong>
        </div>

        <h1>⚙️ Admin Dashboard</h1>

        <div class="stats">
            <div class="stat-box">
                <div class="stat-number">{total_users}</div>
                <div>Total Users</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{total_admins}</div>
                <div>Admins</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{total_api_keys}</div>
                <div>API Keys</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{total_activity}</div>
                <div>Activity Events</div>
            </div>
        </div>

        <div style="margin:20px 0;padding:16px;border-left:4px solid #f39c12;border-radius:4px;background:#fffbf0">
            <strong>Database backup</strong>
            <form action="/api/admin/backup" method="post" style="display:inline;margin-left:12px">
                <button type="submit" style="padding:6px 14px;background:#f39c12;color:white;border:none;border-radius:4px;cursor:pointer">
                    Run backup now
                </button>
            </form>
        </div>

        <div style="margin:20px 0;padding:16px;border-left:4px solid #2980b9;border-radius:4px">
            <strong>System monitoring</strong>
            <a href="/admin/system" style="margin-left:12px;color:#2980b9">
                View system dashboard →
            </a>
        </div>

        <h2>Recent Users</h2>
        <table>
            <thead>
                <tr><th>ID</th><th>Username</th><th>Email</th><th>Registered</th><th>Last Login</th><th>Actions</th></tr>
            </thead>
            <tbody>{users_html}</tbody>
        </table>

        <h2>Recent Activity</h2>
        <table>
            <thead>
                <tr><th>Event</th><th>Username</th><th>IP</th><th>Time</th></tr>
            </thead>
            <tbody>{activity_html}</tbody>
        </table>
    </body>
    </html>
    """


@app.route("/admin/users/<int:user_id>/toggle-admin")
@admin_required
def toggle_admin(user_id):
    if user_id == session["user_id"]:
        return {"error": "Cannot change your own admin status"}, 400

    with get_db() as conn:
        row = conn.execute(
            "SELECT username, is_admin FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    if not row:
        return {"error": "User not found"}, 404

    new_status = 0 if row["is_admin"] else 1
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET is_admin = ? WHERE id = ?",
            (new_status, user_id)
        )

    log.info("admin_toggle",
             admin_id=session["user_id"],
             target_user_id=user_id,
             new_status=new_status,
             ip=request.remote_addr
             )
    log_activity(session["user_id"], "admin_toggle", ip=request.remote_addr)
    return redirect(url_for("admin_dashboard"))


@app.route("/api/admin/stats")
@csrf.exempt
@admin_required
def api_admin_stats():
    with get_db() as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_api_keys = conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0]
        total_activity = conn.execute(
            "SELECT COUNT(*) FROM activity_log").fetchone()[0]
        recent_failed_logins = conn.execute(
            """SELECT COUNT(*) FROM activity_log
               WHERE event = 'login_failed'
               AND created_at > datetime('now', '-24 hours')"""
        ).fetchone()[0]

    return {
        "total_users": total_users,
        "total_api_keys": total_api_keys,
        "total_activity_events": total_activity,
        "failed_logins_last_24h": recent_failed_logins
    }, 200


@app.route("/2fa/setup")
def setup_2fa():
    if "user_id" not in session:
        return redirect(url_for("login_page"))

    with get_db() as conn:
        user = conn.execute(
            "SELECT username, totp_secret, totp_enabled FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if user["totp_enabled"]:
        return redirect(url_for("dashboard"))

    # Generate a new secret if one doesn't exist
    secret = user["totp_secret"]
    if not secret:
        secret = pyotp.random_base32()
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET totp_secret = ? WHERE id = ?",
                (secret, session["user_id"])
            )

    # Generate QR code
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=user["username"],
        issuer_name="DevSecOps App"
    )

    qr = qrcode.QRCode(version=1, box_size=6, border=4)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    qr_b64 = base64.b64encode(buffer.getvalue()).decode()

    token = generate_csrf()
    return f"""
    <html>
    <head><title>Set Up 2FA</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Set Up Two-Factor Authentication</h2>
        <p>Scan this QR code with Google Authenticator, Authy, or any TOTP app:</p>
        <img src="data:image/png;base64,{qr_b64}" style="border:1px solid #ddd;border-radius:8px">
        <p style="color:#666;font-size:13px">
            Or enter this code manually:<br>
            <code style="background:#f5f5f5;padding:4px 8px;border-radius:4px;font-size:14px">{secret}</code>
        </p>
        <form action="/2fa/verify-setup" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Enter the 6-digit code from your app to confirm:</label><br><br>
            <input type="text" name="code" maxlength="6" required
                style="width:100%;padding:8px;font-size:20px;letter-spacing:8px;text-align:center;border:1px solid #ddd;border-radius:6px;box-sizing:border-box"><br><br>
            <button type="submit" style="width:100%;padding:10px;background:#27ae60;color:white;border:none;border-radius:6px;cursor:pointer;font-size:16px">
                Enable 2FA
            </button>
        </form>
        <p><a href="/dashboard">Cancel</a></p>
    </body>
    </html>
    """


@app.route("/2fa/verify-setup", methods=["POST"])
@limiter.limit("5 per minute")
def verify_2fa_setup():
    if "user_id" not in session:
        return redirect(url_for("login_page"))

    code = request.form.get("code", "").strip()

    with get_db() as conn:
        user = conn.execute(
            "SELECT totp_secret FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if not user or not user["totp_secret"]:
        return {"error": "No 2FA secret found"}, 400

    totp = pyotp.TOTP(user["totp_secret"])
    if not totp.verify(code, valid_window=1):
        token = generate_csrf()
        return f"""
        <html>
        <head><title>Invalid Code</title></head>
        <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
            <h2>Invalid Code</h2>
            <p style="color:#e74c3c">The code you entered was incorrect. Please try again.</p>
            <a href="/2fa/setup">← Back to setup</a>
        </body>
        </html>
        """, 400

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = 1 WHERE id = ?",
            (session["user_id"],)
        )

    log.info("2fa_enabled",
             user_id=session["user_id"],
             ip=request.remote_addr
             )
    log_activity(session["user_id"], "2fa_enabled", ip=request.remote_addr)

    return f"""
    <html>
    <head><title>2FA Enabled</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Two-Factor Authentication Enabled!</h2>
        <p>Your account is now protected with 2FA. You'll need your authenticator app every time you log in.</p>
        <a href="/dashboard">Back to dashboard</a>
    </body>
    </html>
    """


@app.route("/2fa/challenge")
def two_fa_challenge():
    if "2fa_user_id" not in session:
        return redirect(url_for("login_page"))

    token = generate_csrf()
    return f"""
    <html>
    <head><title>Two-Factor Authentication</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Two-Factor Authentication</h2>
        <p>Enter the 6-digit code from your authenticator app:</p>
        <form action="/2fa/challenge" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <input type="text" name="code" maxlength="6" required autofocus
                style="width:100%;padding:12px;font-size:24px;letter-spacing:10px;text-align:center;border:1px solid #ddd;border-radius:6px;box-sizing:border-box"><br><br>
            <button type="submit" style="width:100%;padding:10px;background:#2980b9;color:white;border:none;border-radius:6px;cursor:pointer;font-size:16px">
                Verify
            </button>
        </form>
    </body>
    </html>
    """


@app.route("/2fa/challenge", methods=["POST"])
@limiter.limit("5 per minute")
def verify_2fa_challenge():
    if "2fa_user_id" not in session:
        return redirect(url_for("login_page"))

    code = request.form.get("code", "").strip()
    user_id = session["2fa_user_id"]

    with get_db() as conn:
        user = conn.execute(
            "SELECT id, username, totp_secret FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    if not user:
        return redirect(url_for("login_page"))

    totp = pyotp.TOTP(user["totp_secret"])
    if not totp.verify(code, valid_window=1):
        log.warning("2fa_failed",
                    user_id=user_id,
                    ip=request.remote_addr
                    )
        return redirect(url_for("two_fa_challenge"))

    # 2FA passed — complete login
    session.pop("2fa_user_id", None)
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]

    log.info("2fa_login_success",
             user_id=user["id"],
             ip=request.remote_addr
             )
    log_activity(user["id"], "2fa_login_success", ip=request.remote_addr)
    return redirect(url_for("dashboard"))


@app.route("/2fa/disable", methods=["POST"])
@limiter.limit("3 per hour")
def disable_2fa():
    if "user_id" not in session:
        return {"error": "Not logged in"}, 401

    password = request.form.get("password", "")
    with get_db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if not row or not bcrypt.checkpw(
            password.encode("utf-8"), row["password_hash"]):
        return {"error": "Incorrect password"}, 401

    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?",
            (session["user_id"],)
        )

    log.info("2fa_disabled",
             user_id=session["user_id"],
             ip=request.remote_addr
             )
    log_activity(session["user_id"], "2fa_disabled", ip=request.remote_addr)
    return redirect(url_for("dashboard"))


@app.route("/api/admin/backup", methods=["POST"])
@csrf.exempt
@admin_required
def trigger_backup():
    import subprocess
    try:
        result = subprocess.run(
            ["python3", "backup.py", "backup"],
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode == 0:
            log.info("manual_backup_triggered",
                     user_id=session["user_id"],
                     ip=request.remote_addr
                     )
            return {"message": "Backup completed successfully",
                    "output": result.stdout}, 200
        else:
            return {"error": "Backup failed", "output": result.stderr}, 500
    except subprocess.TimeoutExpired:
        return {"error": "Backup timed out"}, 500
    except Exception as e:
        return {"error": str(e)}, 500


@app.route("/admin/system")
@admin_required
def system_dashboard():
    sys_metrics = get_system_metrics()
    db_path = os.environ.get("DB_PATH", "app.db")
    db_metrics = get_db_metrics(db_path)

    with get_db() as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_api_keys = conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0]
        total_activity = conn.execute(
            "SELECT COUNT(*) FROM activity_log").fetchone()[0]
        failed_logins_24h = conn.execute(
            """SELECT COUNT(*) FROM activity_log
               WHERE event = 'login_failed'
               AND created_at > datetime('now', '-24 hours')"""
        ).fetchone()[0]
        new_users_24h = conn.execute(
            """SELECT COUNT(*) FROM users
               WHERE created_at > datetime('now', '-24 hours')"""
        ).fetchone()[0]

    recent_requests = list(request_log)[-20:][::-1]
    recent_errors = list(error_log)[-10:][::-1]

    total_requests = len(request_log)
    error_count = sum(1 for r in request_log if r["status"] >= 400)
    error_rate = round((error_count / total_requests * 100)
                       if total_requests > 0 else 0, 1)

    def status_color(status):
        if status < 300:
            return "#27ae60"
        elif status < 400:
            return "#f39c12"
        elif status < 500:
            return "#e74c3c"
        return "#8e44ad"

    def gauge_color(percent):
        if percent < 60:
            return "#27ae60"
        elif percent < 80:
            return "#f39c12"
        return "#e74c3c"

    requests_html = ""
    for r in recent_requests:
        color = status_color(r["status"])
        req_id = r.get('request_id', '—')
        requests_html += f"""
        <tr>
            <td><span style="background:{color};color:white;padding:2px 6px;border-radius:3px;font-size:11px">{r['status']}</span></td>
            <td>{r['method']}</td>
            <td style="font-family:monospace;font-size:12px">{escape(r['path'])}</td>
            <td style="font-size:12px;color:#666">{r['ip']}</td>
            <td style="font-size:11px;color:#999">{r['time'][11:19]}</td>
        </tr>"""

    errors_html = ""
    for e in recent_errors:
        errors_html += f"""
        <tr>
            <td style="color:#e74c3c">{e['status']}</td>
            <td>{e['method']}</td>
            <td style="font-family:monospace;font-size:12px">{escape(e['path'])}</td>
            <td style="font-size:11px;color:#999">{e['time'][11:19]}</td>
        </tr>"""

    if not errors_html:
        errors_html = '<tr><td colspan="4" style="color:#27ae60;text-align:center;padding:16px">No errors — all good! ✅</td></tr>'

    cpu_color = gauge_color(sys_metrics["cpu_percent"])
    mem_color = gauge_color(sys_metrics["memory_percent"])
    disk_color = gauge_color(sys_metrics["disk_percent"])

    return f"""
    <html>
    <head>
        <title>System Dashboard</title>
        <meta http-equiv="refresh" content="30">
        <style>
            body {{ font-family:sans-serif;max-width:1000px;margin:40px auto;padding:0 20px;color:#333 }}
            h1,h2 {{ color:#2d2d2d }}
            .grid {{ display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:20px 0 }}
            .card {{ background:#f9f9f9;border-radius:8px;padding:20px;border-left:4px solid #ddd }}
            .card-value {{ font-size:28px;font-weight:bold;margin:8px 0 }}
            .card-label {{ font-size:13px;color:#666 }}
            .gauge {{ height:8px;background:#eee;border-radius:4px;margin:8px 0 }}
            .gauge-fill {{ height:100%;border-radius:4px;transition:width 0.3s }}
            table {{ width:100%;border-collapse:collapse;margin-top:12px }}
            th {{ background:#f5f5f5;padding:8px;text-align:left;border-bottom:2px solid #ddd;font-size:13px }}
            td {{ padding:8px;border-bottom:1px solid #eee;font-size:13px }}
            .nav {{ margin-bottom:20px }}
            .refresh-note {{ font-size:12px;color:#999;margin-top:4px }}
            .stat-row {{ display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0 }}
            .stat-box {{ background:#f5f5f5;border-radius:8px;padding:16px;text-align:center }}
            .stat-number {{ font-size:24px;font-weight:bold;color:#2980b9 }}
        </style>
    </head>
    <body>
        <div class="nav">
            <a href="/admin">← Back to admin</a>
            <span style="margin:0 10px">|</span>
            <strong>System Dashboard</strong>
            <span class="refresh-note">Auto-refreshes every 30 seconds</span>
        </div>

        <h1>System Monitor</h1>
        <p style="color:#666">Uptime: <strong>{sys_metrics['uptime']}</strong> &nbsp;|&nbsp;
           Last updated: <strong>{sys_metrics['timestamp'][11:19]} UTC</strong></p>

        <h2>System Resources</h2>
        <div class="grid">
            <div class="card" style="border-left-color:{cpu_color}">
                <div class="card-label">CPU Usage</div>
                <div class="card-value" style="color:{cpu_color}">{sys_metrics['cpu_percent']}%</div>
                <div class="gauge"><div class="gauge-fill" style="width:{sys_metrics['cpu_percent']}%;background:{cpu_color}"></div></div>
            </div>
            <div class="card" style="border-left-color:{mem_color}">
                <div class="card-label">Memory Usage</div>
                <div class="card-value" style="color:{mem_color}">{sys_metrics['memory_percent']}%</div>
                <div class="gauge"><div class="gauge-fill" style="width:{sys_metrics['memory_percent']}%;background:{mem_color}"></div></div>
                <div style="font-size:12px;color:#666">{sys_metrics['memory_used_mb']}MB / {sys_metrics['memory_total_mb']}MB</div>
            </div>
            <div class="card" style="border-left-color:{disk_color}">
                <div class="card-label">Disk Usage</div>
                <div class="card-value" style="color:{disk_color}">{sys_metrics['disk_percent']}%</div>
                <div class="gauge"><div class="gauge-fill" style="width:{sys_metrics['disk_percent']}%;background:{disk_color}"></div></div>
                <div style="font-size:12px;color:#666">{sys_metrics['disk_used_gb']}GB / {sys_metrics['disk_total_gb']}GB</div>
            </div>
        </div>

        <h2>Application Stats</h2>
        <div class="stat-row">
            <div class="stat-box">
                <div class="stat-number">{total_users}</div>
                <div>Total users</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color:#27ae60">{new_users_24h}</div>
                <div>New users (24h)</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color:#{'e74c3c' if failed_logins_24h > 10 else '27ae60'}">{failed_logins_24h}</div>
                <div>Failed logins (24h)</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{total_api_keys}</div>
                <div>Active API keys</div>
            </div>
        </div>

        <div class="stat-row">
            <div class="stat-box">
                <div class="stat-number">{total_requests}</div>
                <div>Requests (since restart)</div>
            </div>
            <div class="stat-box">
                <div class="stat-number" style="color:#{'e74c3c' if error_rate > 5 else '27ae60'}">{error_rate}%</div>
                <div>Error rate</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{db_metrics['size_kb']}KB</div>
                <div>Database size</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{total_activity}</div>
                <div>Activity events</div>
            </div>
        </div>

        <h2>Recent Requests</h2>
        <table>
            <thead>
                <tr><th>ID</th><th>Status</th><th>Method</th><th>Path</th><th>IP</th><th>Time</th></tr>
            </thead>
            <tbody>{requests_html if requests_html else '<tr><td colspan="5" style="text-align:center;padding:16px;color:#999">No requests tracked yet</td></tr>'}</tbody>
        </table>

        <h2>Recent Errors</h2>
        <table>
            <thead>
                <tr><th>Status</th><th>Method</th><th>Path</th><th>Time</th></tr>
            </thead>
            <tbody>{errors_html}</tbody>
        </table>
    </body>
    </html>
    """


@app.route("/admin/system/metrics")
@admin_required
def system_metrics_api():
    """JSON endpoint for system metrics — useful for external monitoring."""
    sys_metrics = get_system_metrics()
    db_path = os.environ.get("DB_PATH", "app.db")
    db_metrics = get_db_metrics(db_path)

    with get_db() as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        failed_logins_24h = conn.execute(
            """SELECT COUNT(*) FROM activity_log
               WHERE event = 'login_failed'
               AND created_at > datetime('now', '-24 hours')"""
        ).fetchone()[0]

    return {
        "system": sys_metrics,
        "database": db_metrics,
        "app": {
            "total_users": total_users,
            "failed_logins_24h": failed_logins_24h,
            "requests_tracked": len(request_log),
            "errors_tracked": len(error_log)
        }
    }, 200


@app.route("/.well-known/security.txt")
def security_txt():
    content = """Contact: mailto:chaudhariaashish18@gmail.com
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en
Canonical: https://aashishchaudhari.duckdns.org/.well-known/security.txt
Policy: https://github.com/AashishChaudhari/devsecops-challenge/blob/main/SECURITY.md
"""
    return content, 200, {"Content-Type": "text/plain"}

@app.route("/forgot-password", methods=["GET"])
def forgot_password_page():
    token = generate_csrf()
    return f"""
    <html>
    <head><title>Forgot Password</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Forgot Password</h2>
        <p>Enter your email address and we'll send you a reset link.</p>
        <form action="/forgot-password" method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            <label>Email address:</label><br>
            <input type="email" name="email" required
                style="width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #ddd;border-radius:6px"><br><br>
            <button type="submit"
                style="width:100%;padding:10px;background:#2980b9;color:white;border:none;border-radius:6px;cursor:pointer">
                Send reset link
            </button>
        </form>
        <p><a href="/login-page">Back to login</a></p>
    </body>
    </html>
    """

@app.route("/forgot-password", methods=["POST"])
@limiter.limit("3 per hour")
def forgot_password():
    email = request.form.get("email", "").strip().lower()

    if not email or "@" not in email:
        return {"error": "Valid email required"}, 400

    # Always show success even if email not found — prevents user enumeration
    success_response = f"""
    <html>
    <head><title>Reset Link Sent</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Check your email</h2>
        <p>If an account exists for <strong>{escape(email)}</strong>,
           we've sent a password reset link.</p>
        <p style="color:#666;font-size:13px">The link expires in 1 hour.</p>
        <a href="/login-page">Back to login</a>
    </body>
    </html>
    """

    with get_db() as conn:
        user = conn.execute(
            "SELECT id, username, email FROM users WHERE email = ?",
            (email,)
        ).fetchone()

    if not user:
        return success_response

    # Generate secure token
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    # Invalidate any existing tokens for this user
    with get_db() as conn:
        conn.execute(
            "UPDATE password_reset_tokens SET used = 1 WHERE user_id = ?",
            (user["id"],)
        )
        conn.execute(
            """INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
               VALUES (?, ?, ?)""",
            (user["id"], token_hash, expires_at)
        )

    sent = send_password_reset_email(user["email"], user["username"], raw_token)
    log.info("password_reset_requested",
        user_id=user["id"],
        email_sent=sent,
        ip=request.remote_addr
    )
    log_activity(user["id"], "password_reset_requested", ip=request.remote_addr)

    return success_response

@app.route("/reset-password/<token>", methods=["GET"])
def reset_password_page(token):
    # Validate token
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_db() as conn:
        row = conn.execute(
            """SELECT id, user_id, expires_at, used
               FROM password_reset_tokens
               WHERE token_hash = ?""",
            (token_hash,)
        ).fetchone()

    if not row:
        return """
        <html><body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
            <h2>Invalid link</h2>
            <p>This reset link is invalid or has already been used.</p>
            <a href="/forgot-password">Request a new link</a>
        </body></html>
        """, 400

    if row["used"]:
        return """
        <html><body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
            <h2>Link already used</h2>
            <p>This reset link has already been used.</p>
            <a href="/forgot-password">Request a new link</a>
        </body></html>
        """, 400

    expires_at = datetime.fromisoformat(row["expires_at"])
    if datetime.now(timezone.utc) > expires_at:
        return """
        <html><body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
            <h2>Link expired</h2>
            <p>This reset link has expired.</p>
            <a href="/forgot-password">Request a new link</a>
        </body></html>
        """, 400

    csrf_token = generate_csrf()
    return f"""
    <html>
    <head><title>Reset Password</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>Reset Your Password</h2>
        <form action="/reset-password/{escape(token)}" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_token}">
            <label>New password:</label><br>
            <input type="password" name="new_password" required minlength="8"
                style="width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #ddd;border-radius:6px"><br>
            <label>Confirm new password:</label><br>
            <input type="password" name="confirm_password" required minlength="8"
                style="width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #ddd;border-radius:6px"><br><br>
            <button type="submit"
                style="width:100%;padding:10px;background:#27ae60;color:white;border:none;border-radius:6px;cursor:pointer">
                Reset Password
            </button>
        </form>
    </body>
    </html>
    """

@app.route("/reset-password/<token>", methods=["POST"])
@limiter.limit("5 per hour")
def reset_password(token):
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if new_password != confirm_password:
        return {"error": "Passwords do not match"}, 400

    is_valid, errors = validate_password_strength(new_password)
    if not is_valid:
        return {"error": errors[0]}, 400

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_db() as conn:
        row = conn.execute(
            """SELECT id, user_id, expires_at, used
               FROM password_reset_tokens
               WHERE token_hash = ?""",
            (token_hash,)
        ).fetchone()

    if not row or row["used"]:
        return {"error": "Invalid or already used reset link"}, 400

    expires_at = datetime.fromisoformat(row["expires_at"])
    if datetime.now(timezone.utc) > expires_at:
        return {"error": "Reset link has expired"}, 400

    # Hash new password
    new_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())

    with get_db() as conn:
        # Update password
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, row["user_id"])
        )
        # Mark token as used
        conn.execute(
            "UPDATE password_reset_tokens SET used = 1 WHERE id = ?",
            (row["id"],)
        )

    log.info("password_reset_complete",
        user_id=row["user_id"],
        ip=request.remote_addr
    )
    log_activity(row["user_id"], "password_reset_complete", ip=request.remote_addr)

    return f"""
    <html>
    <head><title>Password Reset</title></head>
    <body style="font-family:sans-serif;max-width:400px;margin:80px auto;padding:0 20px">
        <h2>✅ Password Reset Successful</h2>
        <p>Your password has been updated. You can now log in with your new password.</p>
        <a href="/login-page"
           style="display:inline-block;padding:10px 20px;background:#2980b9;color:white;
                  text-decoration:none;border-radius:6px">
            Log in
        </a>
    </body>
    </html>
    """

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
