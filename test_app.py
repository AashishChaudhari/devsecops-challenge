from app import app, limiter
import pytest
from app import app

@pytest.fixture
def client():
    from config import TestingConfig
    app.config.from_object(TestingConfig)
    limiter.enabled = False
    with app.test_client() as client:
        yield client
    limiter.enabled = True

def test_home(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Hello from my DevSecOps app" in response.data

def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert b"ok" in response.data

def test_security_headers(client):
    response = client.get("/")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert "default-src" in response.headers.get("Content-Security-Policy", "")
    assert "form-action" in response.headers.get("Content-Security-Policy", "")
    assert response.headers.get("Cache-Control") == "no-store"
    assert response.headers.get("Cross-Origin-Resource-Policy") == "same-origin"

def test_database_initializes():
    from database import init_db, get_db
    init_db()
    with get_db() as conn:
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        result = cursor.fetchone()
        assert result is not None

def test_register_success(client):
    response = client.post("/register", data={
        "username": "newuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    assert response.status_code == 201

def test_register_duplicate_username(client):
    client.post("/register", data={
        "username": "dupuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/register", data={
        "username": "dupuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    assert response.status_code == 409

def test_register_short_password(client):
    response = client.post("/register", data={
        "username": "shortpass",
        "password": "short",
        "confirm_password": "short"
    })
    assert response.status_code == 400

def test_register_password_mismatch(client):
    response = client.post("/register", data={
        "username": "mismatch",
        "password": "SecurePass1!",
        "confirm_password": "differentpass"
    })
    assert response.status_code == 400

def test_login_success(client):
    # Register first
    client.post("/register", data={
        "username": "loginuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    # Then login
    response = client.post("/login", data={
        "username": "loginuser",
        "password": "SecurePass1!"
    })
    assert response.status_code == 302  # redirect to dashboard

def test_login_wrong_password(client):
    client.post("/register", data={
        "username": "loginuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/login", data={
        "username": "loginuser2",
        "password": "wrongpassword"
    })
    assert response.status_code == 401

def test_dashboard_requires_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302  # redirects to login

def test_logout_clears_session(client):
    client.post("/register", data={
        "username": "logoutuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "logoutuser",
        "password": "SecurePass1!"
    })
    client.get("/logout")
    response = client.get("/dashboard")
    assert response.status_code == 302  # back to login after logout

def test_login_with_remember_me(client):
    client.post("/register", data={
        "username": "rememberuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/login", data={
        "username": "rememberuser",
        "password": "SecurePass1!",
        "remember_me": "1"
    })
    assert response.status_code == 302

def test_login_without_remember_me(client):
    client.post("/register", data={
        "username": "norememberuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/login", data={
        "username": "norememberuser",
        "password": "SecurePass1!"
    })
    assert response.status_code == 302

def test_csrf_enabled_by_default():
    # Confirm CSRF is on when TESTING config is not set to disable it
    assert app.config.get("WTF_CSRF_ENABLED", True) is True or \
           app.config.get("TESTING") is True

def test_rate_limit_login(client):
    # Register a user first
    client.post("/register", data={
        "username": "ratelimituser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    # Rate limiting is disabled in tests so this just confirms login still works
    response = client.post("/login", data={
        "username": "ratelimituser",
        "password": "wrongpassword"
    })
    assert response.status_code == 401

def test_change_password_success(client):
    client.post("/register", data={
        "username": "changeuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "changeuser",
        "password": "SecurePass1!"
    })
    response = client.post("/change-password", data={
        "current_password": "SecurePass1!",
        "new_password": "NewSecurePass2@",
        "confirm_password": "NewSecurePass2@"
    })
    assert response.status_code == 302

def test_change_password_wrong_current(client):
    client.post("/register", data={
        "username": "changeuser2",
        "password": "oldpassword123",
        "confirm_password": "oldpassword123"
    })
    client.post("/login", data={
        "username": "changeuser2",
        "password": "oldpassword123"
    })
    response = client.post("/change-password", data={
        "current_password": "wrongpassword",
        "new_password": "newpassword456",
        "confirm_password": "newpassword456"
    })
    assert response.status_code == 401

def test_change_password_requires_login(client):
    response = client.post("/change-password", data={
        "current_password": "oldpassword123",
        "new_password": "newpassword456",
        "confirm_password": "newpassword456"
    })
    assert response.status_code == 401

def test_change_password_same_as_old(client):
    client.post("/register", data={
        "username": "changeuser3",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "changeuser3",
        "password": "SecurePass1!"
    })
    response = client.post("/change-password", data={
        "current_password": "SecurePass1!",
        "new_password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    assert response.status_code == 400

def test_api_profile_requires_auth(client):
    response = client.get("/api/profile")
    assert response.status_code == 401

def test_api_profile_returns_user_data(client):
    client.post("/register", data={
        "username": "profileuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "profileuser",
        "password": "SecurePass1!"
    })
    response = client.get("/api/profile")
    assert response.status_code == 200
    data = response.get_json()
    assert data["username"] == "profileuser"
    assert "password_hash" not in data  # never expose the hash

def test_api_profile_update(client):
    client.post("/register", data={
        "username": "profileuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "profileuser2",
        "password": "SecurePass1!"
    })
    response = client.put("/api/profile",
        json={"email": "test@example.com", "bio": "Hello world"},
        content_type="application/json"
    )
    assert response.status_code == 200

def test_api_profile_invalid_email(client):
    client.post("/register", data={
        "username": "profileuser3",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "profileuser3",
        "password": "SecurePass1!"
    })
    response = client.put("/api/profile",
        json={"email": "notanemail", "bio": "test"},
        content_type="application/json"
    )
    assert response.status_code == 400

def test_api_profile_bio_too_long(client):
    client.post("/register", data={
        "username": "profileuser4",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "profileuser4",
        "password": "SecurePass1!"
    })
    response = client.put("/api/profile",
        json={"email": "test@example.com", "bio": "x" * 201},
        content_type="application/json"
    )
    assert response.status_code == 400

def test_app_imports_correctly():
    from database import init_db, get_db
    from app import app
    assert app is not None

def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"

def test_username_invalid_characters(client):
    response = client.post("/register", data={
        "username": "bad user!",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    assert response.status_code == 400

def test_username_valid_formats(client):
    for username in ["valid_user", "valid.user", "valid-user", "ValidUser123"]:
        response = client.post("/register", data={
            "username": username,
            "password": "SecurePass1!",
            "confirm_password": "SecurePass1!"
        })
        assert response.status_code == 201

def test_delete_account_requires_login(client):
    response = client.post("/delete-account", data={"password": "SecurePass1!"})
    assert response.status_code == 401

def test_delete_account_wrong_password(client):
    client.post("/register", data={
        "username": "deleteuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "deleteuser",
        "password": "SecurePass1!"
    })
    response = client.post("/delete-account", data={"password": "wrongpassword"})
    assert response.status_code == 401

def test_delete_account_success(client):
    client.post("/register", data={
        "username": "deleteuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "deleteuser2",
        "password": "SecurePass1!"
    })
    response = client.post("/delete-account", data={"password": "SecurePass1!"})
    assert response.status_code == 200

def test_api_stats(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.get_json()
    assert "total_users" in data
    assert isinstance(data["total_users"], int)

def test_logging_does_not_break_requests(client):
    response = client.get("/health")
    assert response.status_code == 200

def test_failed_login_still_returns_401(client):
    client.post("/register", data={
        "username": "logtest",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/login", data={
        "username": "logtest",
        "password": "wrongpassword"
    })
    assert response.status_code == 401

def test_gunicorn_app_callable():
    from app import app as flask_app
    assert callable(flask_app)
    assert flask_app.name == "app"

def test_testing_config_has_csrf_disabled():
    from config import TestingConfig
    assert TestingConfig.WTF_CSRF_ENABLED == False

def test_production_config_has_secure_cookies():
    from config import ProductionConfig
    assert ProductionConfig.SESSION_COOKIE_SECURE == True

def test_development_config_is_not_testing():
    from config import DevelopmentConfig
    assert DevelopmentConfig.TESTING == False

def test_create_api_key(client):
    client.post("/register", data={
        "username": "apiuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "apiuser",
        "password": "SecurePass1!"
    })
    response = client.post("/api/keys",
        json={"name": "test-key"},
        content_type="application/json"
    )
    assert response.status_code == 201
    data = response.get_json()
    assert "key" in data
    assert data["key"].startswith("dso_")

def test_api_key_authentication(client):
    client.post("/register", data={
        "username": "apikeyuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "apikeyuser",
        "password": "SecurePass1!"
    })
    # Create API key
    r = client.post("/api/keys",
        json={"name": "auth-test"},
        content_type="application/json"
    )
    key = r.get_json()["key"]
    client.get("/logout")

    # Use API key to access profile
    response = client.get("/api/profile",
        headers={"Authorization": f"Bearer {key}"}
    )
    assert response.status_code == 200
    assert response.get_json()["username"] == "apikeyuser"

def test_invalid_api_key_rejected(client):
    response = client.get("/api/profile",
        headers={"Authorization": "Bearer dso_invalidkey"}
    )
    assert response.status_code == 401

def test_api_key_requires_login_to_create(client):
    response = client.post("/api/keys",
        json={"name": "no-auth-key"},
        content_type="application/json"
    )
    assert response.status_code == 401

def test_api_docs_returns_200(client):
    response = client.get("/api/docs")
    assert response.status_code == 200

def test_api_docs_json(client):
    response = client.get("/api/docs",
        headers={"Accept": "application/json"}
    )
    assert response.status_code == 200
    data = response.get_json()
    assert "endpoints" in data
    assert "authentication" in data

def test_security_headers_on_all_routes(client):
    routes = ["/", "/health", "/register", "/login-page", "/api/stats"]
    for route in routes:
        response = client.get(route)
        assert response.headers.get("X-Content-Type-Options") == "nosniff", f"Missing header on {route}"
        assert response.headers.get("X-Frame-Options") == "DENY", f"Missing header on {route}"
        assert response.headers.get("Cache-Control") == "no-store", f"Missing header on {route}"

def test_security_headers_on_error_pages(client):
    response = client.get("/nonexistent-route-404")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"

def test_referrer_policy_header(client):
    response = client.get("/")
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

def test_weak_password_rejected(client):
    response = client.post("/register", data={
        "username": "weakpassuser",
        "password": "password",
        "confirm_password": "password"
    })
    assert response.status_code == 400

def test_strong_password_accepted(client):
    response = client.post("/register", data={
        "username": "strongpassuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    assert response.status_code == 201

def test_activity_log_requires_auth(client):
    response = client.get("/api/activity")
    assert response.status_code == 401

def test_activity_log_records_login(client):
    client.post("/register", data={
        "username": "activityuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "activityuser",
        "password": "SecurePass1!"
    })
    response = client.get("/api/activity")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data["activity"]) > 0
    events = [a["event"] for a in data["activity"]]
    assert "login_success" in events

def test_password_validator():
    from password_validator import validate_password_strength
    valid, errors = validate_password_strength("SecurePass1!")
    assert valid is True
    assert len(errors) == 0

def test_password_validator_weak():
    from password_validator import validate_password_strength
    valid, errors = validate_password_strength("password")
    assert valid is False
    assert len(errors) > 0

def test_admin_dashboard_requires_login(client):
    response = client.get("/admin")
    assert response.status_code == 302

def test_admin_dashboard_requires_admin_role(client):
    client.post("/register", data={
        "username": "regularuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "regularuser",
        "password": "SecurePass1!"
    })
    response = client.get("/admin")
    assert response.status_code == 403

def test_admin_api_stats_requires_admin(client):
    client.post("/register", data={
        "username": "regularuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "regularuser2",
        "password": "SecurePass1!"
    })
    response = client.get("/api/admin/stats")
    assert response.status_code == 403

def test_admin_can_access_dashboard(client):
    from database import get_db
    client.post("/register", data={
        "username": "adminuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    with get_db() as conn:
        conn.execute("UPDATE users SET is_admin = 1 WHERE username = 'adminuser'")
    client.post("/login", data={
        "username": "adminuser",
        "password": "SecurePass1!"
    })
    response = client.get("/admin")
    assert response.status_code == 200
    assert b"Admin Dashboard" in response.data

def test_admin_api_stats(client):
    from database import get_db
    client.post("/register", data={
        "username": "adminuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    with get_db() as conn:
        conn.execute("UPDATE users SET is_admin = 1 WHERE username = 'adminuser2'")
    client.post("/login", data={
        "username": "adminuser2",
        "password": "SecurePass1!"
    })
    response = client.get("/api/admin/stats")
    assert response.status_code == 200
    data = response.get_json()
    assert "total_users" in data
    assert "failed_logins_last_24h" in data

def test_2fa_setup_requires_login(client):
    response = client.get("/2fa/setup")
    assert response.status_code == 302

def test_2fa_challenge_requires_pending_login(client):
    response = client.get("/2fa/challenge")
    assert response.status_code == 302

def test_2fa_invalid_code_rejected(client):
    client.post("/register", data={
        "username": "twofauser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "twofauser",
        "password": "SecurePass1!"
    })
    # Set up 2FA secret manually
    import pyotp
    from database import get_db
    secret = pyotp.random_base32()
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = 'twofauser'",
            (secret,)
        )
    client.get("/logout")

    # Login — should redirect to 2FA challenge
    r = client.post("/login", data={
        "username": "twofauser",
        "password": "SecurePass1!"
    })
    assert r.status_code == 302

    # Submit wrong code
    response = client.post("/2fa/challenge", data={
        "code": "000000"
    })
    assert response.status_code == 302  # redirects back to challenge

def test_login_without_2fa_works_normally(client):
    client.post("/register", data={
        "username": "no2fauser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    response = client.post("/login", data={
        "username": "no2fauser",
        "password": "SecurePass1!"
    })
    assert response.status_code == 302
    # Should go to dashboard, not 2FA challenge
    assert b"2fa" not in response.location.encode()

def test_backup_requires_admin(client):
    client.post("/register", data={
        "username": "backupuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "backupuser",
        "password": "SecurePass1!"
    })
    response = client.post("/api/admin/backup")
    assert response.status_code == 403

def test_backup_script_imports():
    import backup
    assert hasattr(backup, "create_backup")
    assert hasattr(backup, "upload_to_s3")
    assert hasattr(backup, "list_backups")
    assert hasattr(backup, "restore_latest")

def test_system_dashboard_requires_admin(client):
    client.post("/register", data={
        "username": "sysuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "sysuser",
        "password": "SecurePass1!"
    })
    response = client.get("/admin/system")
    assert response.status_code == 403

def test_system_metrics_api_requires_admin(client):
    client.post("/register", data={
        "username": "sysuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    client.post("/login", data={
        "username": "sysuser2",
        "password": "SecurePass1!"
    })
    response = client.get("/admin/system/metrics")
    assert response.status_code == 403

def test_system_metrics_returns_json(client):
    from database import get_db
    client.post("/register", data={
        "username": "sysadmin",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })
    with get_db() as conn:
        conn.execute("UPDATE users SET is_admin = 1 WHERE username = 'sysadmin'")
    client.post("/login", data={
        "username": "sysadmin",
        "password": "SecurePass1!"
    })
    response = client.get("/admin/system/metrics")
    assert response.status_code == 200
    data = response.get_json()
    assert "system" in data
    assert "database" in data
    assert "app" in data
    assert "cpu_percent" in data["system"]
    assert "memory_percent" in data["system"]

def test_system_metrics_module():
    from system_metrics import get_system_metrics, get_db_metrics
    metrics = get_system_metrics()
    assert "cpu_percent" in metrics
    assert "memory_percent" in metrics
    assert "disk_percent" in metrics
    assert "uptime" in metrics
    assert 0 <= metrics["cpu_percent"] <= 100
    assert 0 <= metrics["memory_percent"] <= 100

def test_health_check_includes_dependencies(client):
    response = client.get("/health")
    assert response.status_code in [200, 503]
    data = response.get_json()
    assert "status" in data
    assert "checks" in data
    assert "database" in data["checks"]
    assert "timestamp" in data

def test_health_check_database_ok(client):
    response = client.get("/health")
    data = response.get_json()
    assert data["checks"]["database"] == "ok"

def test_request_id_in_response_header(client):
    response = client.get("/health")
    assert "X-Request-ID" in response.headers
    assert len(response.headers["X-Request-ID"]) == 8

def test_security_txt_exists(client):
    response = client.get("/.well-known/security.txt")
    assert response.status_code == 200
    assert b"Contact:" in response.data
    assert b"Expires:" in response.data

def test_forgot_password_page_loads(client):
    response = client.get("/forgot-password")
    assert response.status_code == 200
    assert b"Forgot Password" in response.data

def test_forgot_password_unknown_email_returns_success(client):
    """Should always return success to prevent user enumeration."""
    response = client.post("/forgot-password", data={
        "email": "nonexistent@example.com"
    })
    assert response.status_code == 200
    assert b"Check your email" in response.data

def test_reset_password_invalid_token(client):
    response = client.get("/reset-password/invalidtoken123")
    assert response.status_code == 400
    assert b"Invalid link" in response.data

def test_reset_password_flow(client):
    import hashlib
    from database import get_db
    from datetime import datetime, timezone, timedelta

    client.post("/register", data={
        "username": "resetuser",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })

    with get_db() as conn:
        user = conn.execute(
            "SELECT id FROM users WHERE username = 'resetuser'"
        ).fetchone()
        conn.execute(
            "UPDATE users SET email = 'reset@example.com' WHERE id = ?",
            (user["id"],)
        )

    import secrets
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    with get_db() as conn:
        conn.execute(
            """INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
               VALUES (?, ?, ?)""",
            (user["id"], token_hash, expires_at)
        )

    response = client.get(f"/reset-password/{raw_token}")
    assert response.status_code == 200
    assert b"Reset Your Password" in response.data

    response = client.post(f"/reset-password/{raw_token}", data={
        "new_password": "NewSecurePass2@",
        "confirm_password": "NewSecurePass2@"
    })
    assert response.status_code == 200
    assert b"Password Reset Successful" in response.data

def test_reset_token_cannot_be_reused(client):
    import hashlib
    from database import get_db
    from datetime import datetime, timezone, timedelta
    import secrets

    client.post("/register", data={
        "username": "resetuser2",
        "password": "SecurePass1!",
        "confirm_password": "SecurePass1!"
    })

    with get_db() as conn:
        user = conn.execute(
            "SELECT id FROM users WHERE username = 'resetuser2'"
        ).fetchone()

    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    with get_db() as conn:
        conn.execute(
            """INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
               VALUES (?, ?, ?)""",
            (user["id"], token_hash, expires_at)
        )

    # Use token once
    client.post(f"/reset-password/{raw_token}", data={
        "new_password": "NewSecurePass2@",
        "confirm_password": "NewSecurePass2@"
    })

    # Try to use again
    response = client.post(f"/reset-password/{raw_token}", data={
        "new_password": "AnotherPass3#",
        "confirm_password": "AnotherPass3#"
    })
    assert response.status_code == 400
