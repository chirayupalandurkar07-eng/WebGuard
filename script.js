const input = document.getElementById('urlInput');
const button = document.getElementById('scanBtn');
const results = document.getElementById('results');
const verdict = document.getElementById('verdict');
const score = document.getElementById('score');
const reasons = document.getElementById('reasons');
const nextStep = document.getElementById('nextStep');
const historyList = document.getElementById('historyList');

const history = [];

function analyzeUrl(rawUrl) {
  let risk = 0;
  const flags = [];
  const safeRecommendations = 'Low visible risk based on current heuristics. Still verify the source before visiting.';
  const suspiciousRecommendations = 'Do not click immediately. Verify the sender or source through a trusted channel.';
  const dangerousRecommendations = 'Avoid opening this link. Report it or inspect it in a controlled environment.';

  try {
    const url = new URL(rawUrl);
    const host = url.hostname.toLowerCase();
    const href = rawUrl.toLowerCase();
    const keywords = ['login', 'verify', 'secure', 'update', 'account', 'bank', 'password', 'pay'];
    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly'];
    const suspiciousTlds = ['xyz', 'top', 'click', 'buzz', 'work'];

    if (rawUrl.length > 75) {
      risk += 15;
      flags.push('The URL is unusually long, which is common in phishing links.');
    }
    if ((host.match(/\./g) || []).length >= 3) {
      risk += 15;
      flags.push('The domain uses many subdomains, which can hide the real destination.');
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      risk += 20;
      flags.push('The link uses a raw IP address instead of a normal domain.');
    }
    if (shorteners.includes(host)) {
      risk += 20;
      flags.push('The link uses a URL shortener, which hides the final destination.');
    }
    if (suspiciousTlds.some(tld => host.endsWith('.' + tld))) {
      risk += 15;
      flags.push('The domain uses a TLD commonly seen in low-trust or phishing campaigns.');
    }
    const matchedKeywords = keywords.filter(word => href.includes(word));
    if (matchedKeywords.length >= 2) {
      risk += 20;
      flags.push('The URL contains phishing-style keywords like ' + matchedKeywords.join(', ') + '.');
    }
    if (rawUrl.startsWith('http://')) {
      risk += 10;
      flags.push('The link uses HTTP instead of HTTPS.');
    }
    if (host.includes('paypal') || host.includes('microsoft') || host.includes('google')) {
      if (host.split('.').length > 2) {
        risk += 10;
        flags.push('The domain references a major brand in a potentially misleading way.');
      }
    }

    let result = 'Safe';
    let action = safeRecommendations;
    if (risk >= 50) {
      result = 'Dangerous';
      action = dangerousRecommendations;
    } else if (risk >= 25) {
      result = 'Suspicious';
      action = suspiciousRecommendations;
    }

    if (!flags.length) {
      flags.push('No obvious phishing indicators were detected by the current heuristic rules.');
    }

    return { result, risk, flags, action };
  } catch {
    return {
      result: 'Invalid URL',
      risk: 0,
      flags: ['The input could not be parsed as a valid URL.'],
      action: 'Enter a full URL including http:// or https://'
    };
  }
}

function renderHistory() {
  historyList.innerHTML = '';
  if (!history.length) {
    historyList.innerHTML = '<li>No scans yet.</li>';
    return;
  }
  history.slice().reverse().forEach(item => {
    const li = document.createElement('li');
    li.textContent = `${item.url} — ${item.result} (${item.risk}/100)`;
    historyList.appendChild(li);
  });
}

button.addEventListener('click', () => {
  const rawUrl = input.value.trim();
  const analysis = analyzeUrl(rawUrl);
  results.classList.remove('hidden');
  verdict.textContent = analysis.result;
  score.textContent = analysis.risk;
  reasons.innerHTML = '';
  analysis.flags.forEach(flag => {
    const li = document.createElement('li');
    li.textContent = flag;
    reasons.appendChild(li);
  });
  nextStep.textContent = analysis.action;

  if (rawUrl) {
    history.push({ url: rawUrl, result: analysis.result, risk: analysis.risk });
    if (history.length > 5) history.shift();
    renderHistory();
  }
});
