import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

SMTP_EMAIL = os.environ.get("SMTP_EMAIL", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
APP_URL = os.environ.get("APP_URL", "http://localhost:5000")


def send_email(to_email, subject, body_html, body_text=None):
    """Send an email via Gmail SMTP."""
    if not SMTP_EMAIL or not SMTP_PASSWORD:
        print(f"[EMAIL] Would send to {to_email}: {subject}")
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = SMTP_EMAIL
        msg["To"] = to_email

        if body_text:
            msg.attach(MIMEText(body_text, "plain"))
        msg.attach(MIMEText(body_html, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SMTP_EMAIL, SMTP_PASSWORD)
            server.sendmail(SMTP_EMAIL, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"[EMAIL FAILED] {e}")
        return False


def send_password_reset_email(to_email, username, reset_token):
    """Send password reset email with token link."""
    reset_url = f"{APP_URL}/reset-password/{reset_token}"

    body_html = f"""
    <html>
    <body style="font-family:sans-serif;max-width:500px;margin:0 auto;padding:20px">
        <h2>Password Reset Request</h2>
        <p>Hi <strong>{username}</strong>,</p>
        <p>Someone requested a password reset for your DevSecOps Challenge account.</p>
        <p>Click the link below to reset your password:</p>
        <p>
            <a href="{reset_url}"
               style="background:#2980b9;color:white;padding:12px 24px;
                      text-decoration:none;border-radius:6px;display:inline-block">
                Reset Password
            </a>
        </p>
        <p style="color:#666;font-size:13px">
            This link expires in <strong>1 hour</strong> and can only be used once.
        </p>
        <p style="color:#666;font-size:13px">
            If you didn't request this, you can safely ignore this email.
            Your password will not be changed.
        </p>
        <hr style="border:none;border-top:1px solid #eee;margin:20px 0">
        <p style="color:#999;font-size:12px">
            DevSecOps Challenge — {APP_URL}
        </p>
    </body>
    </html>
    """

    body_text = f"""
Password Reset Request

Hi {username},

Someone requested a password reset for your account.

Reset your password here: {reset_url}

This link expires in 1 hour and can only be used once.

If you didn't request this, ignore this email.
    """

    return send_email(
        to_email,
        "Reset your password — DevSecOps Challenge",
        body_html,
        body_text
    )
