# PhishGuard — Phishing Awareness Training Platform

An interactive, web-based security awareness platform that teaches users to recognize phishing emails, malicious URLs, and social engineering tactics — built with secure coding practices aligned to OWASP guidelines.

## Features

- **Phishing Simulator** — 10 realistic email/SMS scenarios (mix of phishing and legitimate messages) with instant, educational feedback and a running score.
- **URL & Message Red-Flag Analyzer** — paste any URL and get a heuristic breakdown of phishing indicators (lookalike domains, suspicious TLDs, urgency keywords, URL shorteners, raw IPs, insecure HTTP, etc.) — without ever contacting the submitted URL.
- **Learn tab** — a quick-reference cheat sheet of common phishing red flags.
- **Secure by design** — see [docs/SECURITY.md](docs/SECURITY.md) for the full list of implemented controls.

## Tech Stack

- **Backend:** Node.js, Express
- **Frontend:** Vanilla HTML/CSS/JS (no framework dependency, no build step)
- **Security middleware:** Helmet (CSP & secure headers), `csrf-csrf` (CSRF protection), `express-validator` (input validation), `express-rate-limit`, `express-session`

## Project Structure

```
phishing-awareness-platform/
├── server.js              # Express app, API routes, security middleware
├── data/
│   └── scenarios.json     # Phishing/legitimate scenario content + answers
├── public/                # Static frontend
│   ├── index.html
│   ├── css/style.css
│   └── js/app.js
├── docs/
│   ├── SECURITY.md                    # Security documentation
│   └── vulnerability-checklist.pdf    # OWASP-based vulnerability checklist
├── .env.example
├── package.json
└── README.md
```

## Installation & Running Locally

**Prerequisites:** Node.js 18+ and npm.

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd phishing-awareness-platform

# 2. Install dependencies
npm install

# 3. Configure environment variables
cp .env.example .env
# then edit .env and set strong random values for SESSION_SECRET and CSRF_SECRET

# 4. Start the server
npm start
```

The app will be available at **http://localhost:3000**.

> Generate strong secrets with: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`

## Deploying a Live URL

This app works on any Node-friendly host (Render, Railway, Fly.io, Vercel [with adapter], a VPS, etc.):

1. Push this repository to GitHub.
2. Create a new web service on your chosen host, pointing at this repo.
3. Set the build command to `npm install` and the start command to `npm start`.
4. Add the environment variables from `.env.example` (`SESSION_SECRET`, `CSRF_SECRET`, `NODE_ENV=production`) in the host's dashboard — **never commit real secrets to GitHub**.
5. Once deployed over HTTPS, the `secure` cookie flags (enabled automatically when `NODE_ENV=production`) will take effect.

## How Scoring Works

Each scenario can only be scored once per session (tracked server-side, not in a cookie the client can tamper with). Refreshing the page keeps your session score; starting a new incognito session resets it.

## Security Documentation

See [docs/SECURITY.md](docs/SECURITY.md) for a full write-up of the OWASP-aligned controls implemented in this project, and [docs/vulnerability-checklist.pdf](docs/vulnerability-checklist.pdf) for the submission checklist.

## License

MIT — built for educational purposes as part of an internship cybersecurity track.
