/**
 * Phishing Awareness Training Platform — Server
 * -----------------------------------------------
 * Implements:
 *  - Strict Content-Security-Policy & secure headers (helmet)
 *  - CSRF protection (double-submit cookie pattern via csrf-csrf)
 *  - Input validation & sanitization (express-validator)
 *  - Rate limiting on API routes
 *  - Session-based scoring (no sensitive data stored client-side)
 */

require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const { doubleCsrf } = require('csrf-csrf');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// 1. Core secure middleware
// ---------------------------------------------------------------------------
app.disable('x-powered-by'); // don't reveal the tech stack

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'no-referrer' },
  })
);

app.use(express.json({ limit: '10kb' })); // small limit: mitigates body-based DoS
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(cookieParser(process.env.COOKIE_SECRET || 'dev-only-cookie-secret-change-me'));

app.use(
  session({
    name: 'pat.sid',
    secret: process.env.SESSION_SECRET || 'dev-only-secret-change-me',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      secure: IS_PROD, // requires HTTPS in production
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  })
);

// ---------------------------------------------------------------------------
// 2. CSRF protection (double-submit cookie pattern)
// ---------------------------------------------------------------------------
const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET || 'dev-only-csrf-secret-change-me',
  cookieName: 'pat.csrf',
  cookieOptions: {
    httpOnly: true,
    sameSite: 'strict',
    secure: IS_PROD,
  },
  getTokenFromRequest: (req) => req.headers['x-csrf-token'],
});

// Endpoint the frontend calls once on load to obtain a CSRF token
app.get('/api/csrf-token', (req, res) => {
  const token = generateToken(req, res);
  res.json({ csrfToken: token });
});

// ---------------------------------------------------------------------------
// 3. Rate limiting (mitigates brute-force / scripted abuse of the API)
// ---------------------------------------------------------------------------
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
});
app.use('/api/', apiLimiter);

// ---------------------------------------------------------------------------
// 4. Static frontend
// ---------------------------------------------------------------------------
app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// 5. Scenario data (loaded once at startup)
// ---------------------------------------------------------------------------
const scenarios = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'data', 'scenarios.json'), 'utf-8')
);

// Strip the answer-revealing fields before sending scenarios to the client
function toPublicScenario(s) {
  return {
    id: s.id,
    channel: s.channel,
    from: s.from,
    subject: s.subject,
    body: s.body,
  };
}

// ---------------------------------------------------------------------------
// 6. Helper: centralized validation error handler
// ---------------------------------------------------------------------------
function handleValidation(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ error: 'Invalid input', details: errors.array() });
  }
  next();
}

// ---------------------------------------------------------------------------
// 7. Routes
// ---------------------------------------------------------------------------

// GET all scenarios (answers withheld)
app.get('/api/scenarios', (req, res) => {
  res.json(scenarios.map(toPublicScenario));
});

// POST an answer for a scenario — CSRF-protected, validated, session-scored
app.post(
  '/api/submit-answer',
  doubleCsrfProtection,
  [
    body('scenarioId').isInt({ min: 1 }).toInt(),
    body('answer').isIn(['phishing', 'legitimate']),
  ],
  handleValidation,
  (req, res) => {
    const { scenarioId, answer } = req.body;
    const scenario = scenarios.find((s) => s.id === scenarioId);

    if (!scenario) {
      return res.status(404).json({ error: 'Scenario not found' });
    }

    if (!req.session.answered) req.session.answered = {};
    if (!req.session.score) req.session.score = 0;

    // Prevent re-scoring the same scenario twice in one session
    const alreadyAnswered = Boolean(req.session.answered[scenarioId]);
    const correct = answer === scenario.type;

    if (!alreadyAnswered) {
      req.session.answered[scenarioId] = true;
      if (correct) req.session.score += 1;
    }

    res.json({
      correct,
      correctAnswer: scenario.type,
      redFlags: scenario.redFlags,
      explanation: scenario.explanation,
      scoreSoFar: req.session.score,
      totalAnswered: Object.keys(req.session.answered).length,
    });
  }
);

// GET current session score/progress
app.get('/api/progress', (req, res) => {
  res.json({
    scoreSoFar: req.session.score || 0,
    totalAnswered: req.session.answered ? Object.keys(req.session.answered).length : 0,
    totalScenarios: scenarios.length,
  });
});

// POST a URL for red-flag analysis — CSRF-protected & strictly validated
app.post(
  '/api/analyze-url',
  doubleCsrfProtection,
  [
    body('url')
      .trim()
      .isLength({ min: 1, max: 2048 })
      .withMessage('URL must be between 1 and 2048 characters'),
  ],
  handleValidation,
  (req, res) => {
    const rawInput = req.body.url;
    const result = analyzeUrl(rawInput);
    res.json(result);
  }
);

/**
 * Heuristic URL/text analyzer. This performs pattern-based checks only
 * (no live network requests are made to the submitted URL — that would
 * create an SSRF risk and could notify an attacker's server).
 */
function analyzeUrl(rawInput) {
  const flags = [];
  let candidate = rawInput.trim();

  // Try to parse as a URL; if it fails, treat the raw text as suspicious input
  let parsed = null;
  try {
    const withScheme = /^[a-zA-Z]+:\/\//.test(candidate) ? candidate : `http://${candidate}`;
    parsed = new URL(withScheme);
  } catch (err) {
    flags.push('Input is not a well-formed URL.');
    return { input: sanitizeForDisplay(rawInput), riskLevel: 'unknown', flags };
  }

  const hostname = parsed.hostname.toLowerCase();

  // 1. Raw IP address instead of a domain name
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    flags.push('The link uses a raw IP address instead of a domain name.');
  }

  // 2. Excessive subdomains (common obfuscation technique)
  const labelCount = hostname.split('.').length;
  if (labelCount > 4) {
    flags.push('The domain has an unusually high number of subdomains, which is often used to disguise the real destination.');
  }

  // 3. Suspicious keywords combined with a non-corporate domain
  const urgencyWords = ['verify', 'secure', 'update', 'confirm', 'unlock', 'suspend', 'account'];
  const matchedWords = urgencyWords.filter((w) => hostname.includes(w));
  if (matchedWords.length > 0) {
    flags.push(`The domain name contains urgency/trust-related keywords (${matchedWords.join(', ')}) often used to appear legitimate.`);
  }

  // 4. Lookalike brand name check (very common brands + a hyphen or extra word)
  const knownBrands = ['paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix', 'bankofamerica', 'usps', 'fedex', 'facebook'];
  const brandHit = knownBrands.find((b) => hostname.includes(b));
  if (brandHit) {
    const isOfficial =
      hostname === `${brandHit}.com` || hostname.endsWith(`.${brandHit}.com`);
    if (!isOfficial) {
      flags.push(`The domain references the brand "${brandHit}" but is not that brand's official domain — a common impersonation technique.`);
    }
  }

  // 5. Use of a URL shortener (hides the real destination)
  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly'];
  if (shorteners.some((s) => hostname === s)) {
    flags.push('This is a shortened link, which hides the real destination domain.');
  }

  // 6. Non-standard / unusual TLD often abused in cheap phishing campaigns
  const suspiciousTlds = ['.info', '.xyz', '.top', '.click', '.link', '.zip', '.country'];
  if (suspiciousTlds.some((tld) => hostname.endsWith(tld))) {
    flags.push('The domain uses a top-level domain frequently associated with low-cost, disposable phishing sites.');
  }

  // 7. Insecure scheme
  if (parsed.protocol === 'http:') {
    flags.push('The link uses unencrypted HTTP rather than HTTPS.');
  }

  // 8. "@" trick in URLs (everything before @ is ignored by browsers)
  if (candidate.includes('@') && candidate.indexOf('@') < candidate.indexOf(hostname.split('.')[0] || '')) {
    flags.push('The URL contains an "@" symbol, a technique used to disguise the real destination after it.');
  }

  let riskLevel = 'low';
  if (flags.length >= 3) riskLevel = 'high';
  else if (flags.length >= 1) riskLevel = 'medium';

  return {
    input: sanitizeForDisplay(rawInput),
    hostname,
    riskLevel,
    flags,
  };
}

// Basic output encoding to prevent reflected XSS if ever rendered unescaped
function sanitizeForDisplay(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

// ---------------------------------------------------------------------------
// 8. Central error handler (never leak stack traces to the client)
// ---------------------------------------------------------------------------
app.use((err, req, res, next) => {
  if (err && err.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
  }
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`Phishing Awareness Training Platform running on http://localhost:${PORT}`);
});

module.exports = { app, analyzeUrl };
