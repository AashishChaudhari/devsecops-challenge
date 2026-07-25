# DevSecOps Challenge — Production-Grade Secure CI/CD Pipeline

[![CI Pipeline](https://github.com/AashishChaudhari/devsecops-challenge/actions/workflows/ci.yml/badge.svg)](https://github.com/AashishChaudhari/devsecops-challenge/actions/workflows/ci.yml)

A production-grade DevSecOps project built from scratch over 60 days as part of Leapfrog Technology's [#60DaysOfLearning2026](https://twitter.com/hashtag/60DaysOfLearning2026) challenge.

**Live:** https://aashishchaudhari.duckdns.org  
**API Docs:** https://aashishchaudhari.duckdns.org/api/docs

---

## What this is

A Flask web application with full user authentication, API key management, account activity logging, and password strength enforcement — deployed on AWS EC2 behind Nginx with HTTPS, protected by a 7-tool automated security pipeline that gates every merge to main.

Built by someone who started with no DevOps experience. Every tool, every layer, every test written and understood — not copy-pasted.

---

## The Security Pipeline

Every push triggers this automatically. Nothing reaches `main` without passing all blocking checks.

| # | Tool | What it catches | Blocks? |
|---|---|---|---|
| 1 | **Gitleaks** | Leaked secrets in git history | ✅ |
| 2 | **pip-audit** | Vulnerable Python dependencies | ✅ |
| 3 | **pytest** | Broken functionality and security regressions | ✅ |
| 4 | **SonarQube Cloud** | Code quality and security smells | Reports |
| 5 | **Docker build + smoke test** | Image build failures and startup crashes | ✅ |
| 6 | **Trivy** | OS-level CVEs in the container image | ✅ |
| 7 | **OWASP ZAP** | Live web app vulnerabilities (XSS, headers, etc.) | Reports |
| 8 | **Auto-deploy** | Deploys to AWS EC2 on successful merge | — |

Branch protection enforces that every PR must pass all blocking checks before merge — even for the repo owner.

---

## Application Security

**Authentication & Sessions**
- bcrypt password hashing with automatic salting
- Password strength enforcement (uppercase, lowercase, number, special char)
- Session cookies: HttpOnly, SameSite=Lax, server-side expiry
- CSRF protection on every form
- Rate limiting: 5 login attempts/minute, 10 registrations/hour
- Remember Me with 30-day persistent sessions
- Password change requires current password (prevents session hijacking → takeover)
- Account deletion with password confirmation

**API Security**
- API key authentication (Bearer token)
- Keys hashed with SHA-256 before storage — never stored in plaintext
- Shown only once at creation
- `/api/activity` endpoint — users can see their own login history

**HTTP Security Headers (WSGI middleware — covers every response including errors)**
```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Content-Security-Policy: default-src 'self'
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), microphone=()
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
X-Permitted-Cross-Domain-Policies: none
Cache-Control: no-store
```

---

## Infrastructure

**Container**
- Multi-stage Docker build (no build tools in final image)
- Non-root user (`appuser`)
- `.dockerignore` shrinks build context from 72MB → 51KB
- Gunicorn WSGI server (not Flask dev server)
- Docker Compose for stack orchestration
- HEALTHCHECK on `/health` endpoint

**AWS EC2**
- UFW firewall (deny all except 22, 80, 443)
- Fail2ban (SSH brute-force: 3 attempts = 24h ban)
- SSH key-only auth (passwords disabled)
- Automatic security updates
- Nginx reverse proxy
- Let's Encrypt SSL certificate (HTTPS enforced)

**Monitoring**
- Structured JSON logging (structlog) on every request and auth event
- Real-time Discord webhook alerts: failed logins, registrations, rate limit hits
- Security monitor running as systemd service
- Dependabot for automated weekly dependency updates

---

## The Vulnerable Demo

`/vulnerable-demo` — a deliberately broken Flask app used to learn the full security lifecycle:

```
Built vulnerable → Exploited manually (XSS + SQLi)
→ Scanned with OWASP ZAP → Fixed properly
→ Re-scanned to confirm → ZAP warnings: 7 → 0
```

See [vulnerable-demo/README.md](./vulnerable-demo/README.md)

---

## Architecture

```
Developer
    │ git push
    ▼
GitHub (feature branch)
    │ triggers
    ▼
GitHub Actions ──────────────────────────────────┐
│ Gitleaks → pip-audit → pytest (54 tests)       │
│ SonarQube → Docker build+smoke → Trivy → ZAP  │
└─────────────────────────────────────────────────┘
    │ merge to main
    ▼
Auto-deploy (SSH)
    │
    ▼
AWS EC2 (t2.micro Free Tier)
│
├── Nginx (reverse proxy + SSL termination)
├── Gunicorn → Flask app (Docker, non-root)
├── SQLite database
├── UFW + Fail2ban
├── Let's Encrypt certificate
└── Security monitor (systemd + Discord alerts)
    │
    ▼
Browser (HTTPS only)
```

---

## API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/health` | — | Health check |
| GET | `/api/docs` | — | Full API documentation |
| GET | `/api/stats` | — | User count |
| GET | `/api/profile` | Session or API key | Your profile |
| PUT | `/api/profile` | Session or API key | Update profile |
| GET | `/api/activity` | Session or API key | Your login history |
| GET | `/api/keys` | Session | List API keys |
| POST | `/api/keys` | Session | Create API key |
| DELETE | `/api/keys/<id>` | Session | Delete API key |

---

## Tech Stack

**App:** Python, Flask, SQLite, bcrypt, Flask-WTF, Flask-Limiter, structlog, Gunicorn  
**Security:** Gitleaks, pip-audit, SonarQube Cloud, Trivy, OWASP ZAP  
**Infra:** AWS EC2, Nginx, Let's Encrypt, UFW, Fail2ban, Docker Compose  
**CI/CD:** GitHub Actions, Dependabot  
**Alerts:** Discord webhooks, systemd  

---

## Running locally

```bash
git clone https://github.com/AashishChaudhari/devsecops-challenge.git
cd devsecops-challenge
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in your values
python3 app.py
```

## Running with Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
```

## Tests

```bash
pytest test_app.py -v   # 54 tests
```

---

## Background

Built day by day as part of Leapfrog Technology's **#60DaysOfLearning2026** challenge.  
Started from zero Linux experience. Every tool understood, not just installed.

Twitter/X: [#60DaysOfLearning2026](https://x.com/aashishhq) · [#LearningWithLeapfrog](https://twitter.com/hashtag/LearningWithLeapfrog) · [@lftechnology](https://x.com/lftechnology)
