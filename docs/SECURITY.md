# Security Documentation — PhishGuard

This document explains the secure coding practices implemented in this project and maps them to relevant OWASP guidance. It's written to support the project's "Security Documentation" and "Vulnerability Checklist" deliverables.

## 1. Threat Model (Summary)

This is a low-sensitivity educational app (no real user accounts, payments, or personal data beyond an in-memory session score), but it was built as if it handled real stakes, to demonstrate secure coding practices:

- **Assets:** session integrity (quiz score), server availability, user trust in the tool's recommendations.
- **Threats considered:** Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), injection attacks, clickjacking, denial-of-service via oversized requests, Server-Side Request Forgery (SSRF) via the URL analyzer, information disclosure via error messages.

## 2. Controls Implemented

### 2.1 Cross-Site Scripting (XSS) — OWASP A03:2021 (Injection)
- The frontend **never uses `innerHTML` with dynamic/untrusted data**. All scenario text, analyzer output, and feedback are inserted via `textContent`, which cannot execute markup.
- A strict **Content-Security-Policy** (via Helmet) disallows inline scripts/styles and restricts script sources to `'self'`, which would block most injected-script XSS payloads even if one slipped through.
- Server-side, a `sanitizeForDisplay()` helper HTML-encodes any user-submitted text that is echoed back in API responses (defense in depth).

### 2.2 Cross-Site Request Forgery (CSRF) — OWASP A01:2021 (Broken Access Control)
- All state-changing endpoints (`POST /api/submit-answer`, `POST /api/analyze-url`) are protected using the **double-submit cookie pattern** (`csrf-csrf` library).
- The client fetches a token from `GET /api/csrf-token` and must echo it back in the `X-CSRF-Token` header on every state-changing request; requests without a valid, matching token are rejected with `403`.
- Session and CSRF cookies are set with `SameSite=Strict` and `HttpOnly`, and `Secure` in production, limiting cross-site cookie leakage and client-side script access.

### 2.3 Input Validation & Sanitization — OWASP A03:2021 (Injection)
- `express-validator` enforces strict server-side validation on every input:
  - `scenarioId` must be a positive integer.
  - `answer` must be one of a fixed allow-list (`phishing` | `legitimate`).
  - `url` input is length-bounded (1–2048 chars) before analysis.
- Request bodies are size-limited (`10kb`) to reduce the risk of large-payload abuse.
- Validation failures return a generic `400` response — never a stack trace or internal detail.

### 2.4 Security Headers — OWASP Secure Headers Project
Implemented via `helmet`:
- `Content-Security-Policy` — restricts allowed sources for scripts, styles, images, and frame embedding (`frame-ancestors 'none'` to prevent clickjacking).
- `X-Content-Type-Options: nosniff` — prevents MIME-sniffing attacks.
- `X-Frame-Options: SAMEORIGIN` — defense-in-depth against clickjacking.
- `Referrer-Policy: no-referrer` — avoids leaking URLs (which may contain the analyzed text) to third parties.
- `X-Powered-By` header disabled — reduces tech-stack fingerprinting.

### 2.5 Session Management — OWASP Session Management Cheat Sheet
- Sessions use `httpOnly`, `sameSite: strict` cookies, with `secure: true` enforced automatically when `NODE_ENV=production`.
- Scoring logic lives **server-side in the session**, not in a client-editable cookie or `localStorage`, preventing users from forging a perfect score.
- Each scenario can only be scored once per session, preventing answer-resubmission abuse.

### 2.6 Rate Limiting — OWASP API Security Top 10 (API4: Unrestricted Resource Consumption)
- `express-rate-limit` caps all `/api/*` traffic per IP (200 requests / 15 minutes by default), mitigating scripted abuse and basic denial-of-service attempts.

### 2.7 SSRF Prevention in the URL Analyzer
- The analyzer performs **pattern-based, offline analysis only** (regex/string checks on the submitted text). It **never makes an outbound HTTP request to the submitted URL**, which avoids classic SSRF risks (e.g., an attacker using the analyzer to probe internal network addresses or notify their own server that a link was "checked").

### 2.8 Error Handling & Information Disclosure — OWASP A09:2021 (Security Logging and Monitoring Failures)
- A centralized Express error handler returns generic JSON error messages to clients and logs full details only server-side (`console.error`), so stack traces and internal paths are never exposed to users.

### 2.9 Secrets Management
- Session, CSRF, and cookie-signing secrets are loaded from environment variables (`dotenv`), with a `.env.example` template provided and `.env` excluded via `.gitignore` — no secrets are committed to source control.

## 3. Known Limitations / Out of Scope

- No persistent database or user authentication is implemented (the project brief does not require accounts); if extended with real user accounts, add password hashing (bcrypt/argon2), account lockout, and MFA.
- The URL analyzer uses heuristic pattern matching for educational purposes — it is **not** a substitute for a production threat-intelligence or URL-reputation API.
- Rate limiting is in-memory and per-instance; a production deployment behind multiple instances should use a shared store (e.g., Redis) for consistent limits.

## 4. How to Verify These Controls

```bash
# Confirm security headers are present
curl -I http://localhost:3000/

# Confirm CSRF protection rejects requests without a valid token (expect 403)
curl -X POST http://localhost:3000/api/submit-answer \
  -H "Content-Type: application/json" \
  -d '{"scenarioId":1,"answer":"phishing"}'

# Confirm input validation rejects malformed input (expect 400)
curl -X POST http://localhost:3000/api/submit-answer \
  -H "Content-Type: application/json" -H "X-CSRF-Token: <token>" \
  -d '{"scenarioId":"not-a-number","answer":"maybe"}'
```
