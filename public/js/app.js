'use strict';

/**
 * Frontend app logic.
 * Security notes:
 *  - All dynamic text is inserted via textContent, never innerHTML, to
 *    prevent DOM-based XSS even if scenario content were ever compromised.
 *  - Every state-changing request (submit-answer, analyze-url) carries the
 *    CSRF token obtained from /api/csrf-token in the X-CSRF-Token header.
 */

let csrfToken = null;
let scenarios = [];
let currentIndex = 0;
let answeredState = {}; // scenarioId -> { correct, locked }

const quizContainer = document.getElementById('quizContainer');
const prevBtn = document.getElementById('prevBtn');
const nextBtn = document.getElementById('nextBtn');
const progressLabel = document.getElementById('progressLabel');
const scoreBadge = document.getElementById('scoreBadge');

// ---------------------------------------------------------------------------
// Tab navigation
// ---------------------------------------------------------------------------
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));

    btn.classList.add('active');
    btn.setAttribute('aria-selected', 'true');
    document.getElementById(btn.dataset.tab).classList.add('active');
  });
});

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
async function init() {
  await fetchCsrfToken();
  await loadScenarios();
  await refreshProgress();
  renderScenario(currentIndex);
}

async function fetchCsrfToken() {
  const res = await fetch('/api/csrf-token');
  const data = await res.json();
  csrfToken = data.csrfToken;
}

async function loadScenarios() {
  const res = await fetch('/api/scenarios');
  scenarios = await res.json();
}

async function refreshProgress() {
  const res = await fetch('/api/progress');
  const data = await res.json();
  scoreBadge.textContent = `Score: ${data.scoreSoFar} / ${data.totalScenarios}`;
}

// ---------------------------------------------------------------------------
// Quiz rendering
// ---------------------------------------------------------------------------
function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function renderScenario(index) {
  const scenario = scenarios[index];
  if (!scenario) return;

  clearChildren(quizContainer);

  const channelTag = document.createElement('span');
  channelTag.className = 'scenario-channel';
  channelTag.textContent = scenario.channel.toUpperCase();
  quizContainer.appendChild(channelTag);

  const fromLine = document.createElement('div');
  fromLine.className = 'scenario-meta';
  const fromStrong = document.createElement('strong');
  fromStrong.textContent = 'From: ';
  fromLine.appendChild(fromStrong);
  fromLine.appendChild(document.createTextNode(scenario.from));
  quizContainer.appendChild(fromLine);

  const subject = document.createElement('div');
  subject.className = 'scenario-subject';
  subject.textContent = scenario.subject;
  quizContainer.appendChild(subject);

  const body = document.createElement('div');
  body.className = 'scenario-body';
  body.textContent = scenario.body;
  quizContainer.appendChild(body);

  const existing = answeredState[scenario.id];

  if (existing && existing.locked) {
    renderFeedback(existing);
  } else {
    const btnRow = document.createElement('div');
    btnRow.className = 'answer-buttons';

    const phishBtn = document.createElement('button');
    phishBtn.className = 'btn btn-danger';
    phishBtn.textContent = '🎣 This is Phishing';
    phishBtn.addEventListener('click', () => submitAnswer(scenario.id, 'phishing'));

    const legitBtn = document.createElement('button');
    legitBtn.className = 'btn btn-success';
    legitBtn.textContent = '✅ This is Legitimate';
    legitBtn.addEventListener('click', () => submitAnswer(scenario.id, 'legitimate'));

    btnRow.appendChild(phishBtn);
    btnRow.appendChild(legitBtn);
    quizContainer.appendChild(btnRow);
  }

  progressLabel.textContent = `Scenario ${index + 1} of ${scenarios.length}`;
  prevBtn.disabled = index === 0;
  nextBtn.disabled = index === scenarios.length - 1;
}

function renderFeedback(result) {
  const feedback = document.createElement('div');
  feedback.className = `feedback ${result.correct ? 'correct' : 'incorrect'}`;

  const heading = document.createElement('h4');
  heading.textContent = result.correct
    ? '✅ Correct!'
    : `❌ Not quite — this was actually ${result.correctAnswer}.`;
  feedback.appendChild(heading);

  const explanation = document.createElement('p');
  explanation.textContent = result.explanation;
  feedback.appendChild(explanation);

  if (result.redFlags && result.redFlags.length > 0) {
    const flagsHeading = document.createElement('p');
    flagsHeading.innerHTML = ''; // ensure clean
    flagsHeading.textContent = 'Red flags to notice:';
    feedback.appendChild(flagsHeading);

    const list = document.createElement('ul');
    result.redFlags.forEach((flag) => {
      const li = document.createElement('li');
      li.textContent = flag;
      list.appendChild(li);
    });
    feedback.appendChild(list);
  }

  quizContainer.appendChild(feedback);
}

async function submitAnswer(scenarioId, answer) {
  try {
    const res = await fetch('/api/submit-answer', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ scenarioId, answer }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      console.error('Submit failed:', err);
      return;
    }

    const result = await res.json();
    answeredState[scenarioId] = { ...result, locked: true };
    renderScenario(currentIndex);
    scoreBadge.textContent = `Score: ${result.scoreSoFar} / ${scenarios.length}`;
  } catch (e) {
    console.error('Network error submitting answer', e);
  }
}

prevBtn.addEventListener('click', () => {
  if (currentIndex > 0) {
    currentIndex -= 1;
    renderScenario(currentIndex);
  }
});

nextBtn.addEventListener('click', () => {
  if (currentIndex < scenarios.length - 1) {
    currentIndex += 1;
    renderScenario(currentIndex);
  }
});

// ---------------------------------------------------------------------------
// URL Analyzer
// ---------------------------------------------------------------------------
const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const analyzerResult = document.getElementById('analyzerResult');

analyzeBtn.addEventListener('click', analyzeUrl);
urlInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') analyzeUrl();
});

async function analyzeUrl() {
  const value = urlInput.value.trim();
  if (!value) return;

  analyzeBtn.disabled = true;
  try {
    const res = await fetch('/api/analyze-url', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ url: value }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      renderAnalyzerError(err.error || 'Could not analyze this input.');
      return;
    }

    const data = await res.json();
    renderAnalyzerResult(data);
  } catch (e) {
    renderAnalyzerError('Network error — please try again.');
  } finally {
    analyzeBtn.disabled = false;
  }
}

function renderAnalyzerError(message) {
  clearChildren(analyzerResult);
  analyzerResult.hidden = false;
  const p = document.createElement('p');
  p.textContent = message;
  analyzerResult.appendChild(p);
}

function renderAnalyzerResult(data) {
  clearChildren(analyzerResult);
  analyzerResult.hidden = false;

  const pill = document.createElement('span');
  pill.className = `risk-pill risk-${data.riskLevel}`;
  pill.textContent = `${data.riskLevel} risk`;
  analyzerResult.appendChild(pill);

  if (data.hostname) {
    const hostLine = document.createElement('p');
    const strong = document.createElement('strong');
    strong.textContent = 'Detected domain: ';
    hostLine.appendChild(strong);
    hostLine.appendChild(document.createTextNode(data.hostname));
    analyzerResult.appendChild(hostLine);
  }

  if (data.flags && data.flags.length > 0) {
    const list = document.createElement('ul');
    data.flags.forEach((flag) => {
      const li = document.createElement('li');
      li.textContent = flag;
      list.appendChild(li);
    });
    analyzerResult.appendChild(list);
  } else {
    const okMsg = document.createElement('p');
    okMsg.textContent = 'No common red flags detected — but always stay cautious with unexpected links.';
    analyzerResult.appendChild(okMsg);
  }
}

init();
