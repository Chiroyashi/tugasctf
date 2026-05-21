from flask import Flask, request, render_template_string
import requests
from urllib.parse import urlparse
import ipaddress
import socket
app = Flask(__name__)
ALLOWED_SCHEMES = {'http', 'https'}
BLOCKED_HOSTNAMES = {
    'localhost', '127.0.0.1', '0.0.0.0',
    'metadata', 'metadata.google.internal', 'metadata.google.internal.',
    'metadata.internal', 'kubernetes.default.svc',
}
BLOCKED_NETWORKS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
    ipaddress.ip_network('0.0.0.0/8'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
    ipaddress.ip_network('fe80::/10'),
]
def is_safe_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return False, 'Hanya skema http/https yang diizinkan'
    hostname = parsed.hostname
    if not hostname:
        return False, 'URL tidak valid'
    if hostname in BLOCKED_HOSTNAMES:
        return False, 'Hostname tidak diizinkan'
    if hostname.count('.') == 0 and hostname != 'localhost':
        try:
            ipaddress.ip_address(hostname)
            return False, 'IP tidak diizinkan (hostname harus domain)'
        except ValueError:
            pass
    try:
        ip_str = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(ip_str)
        for net in BLOCKED_NETWORKS:
            if ip_obj in net:
                return False, f'IP {ip_str} berada di range private/terlarang'
    except socket.gaierror:
        return False, 'Hostname tidak dapat diresolve'
    return True, ''
HTML = '''<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SSRF Lab (Secure)</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&family=Syne:wght@400;600;700&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d0d0f;
    --surface: #141417;
    --surface2: #1c1c21;
    --border: rgba(255,255,255,0.07);
    --border-hover: rgba(255,255,255,0.15);
    --text: #e8e8ec;
    --muted: #6b6b78;
    --accent: #e8ff47;
    --accent-dim: rgba(232,255,71,0.12);
    --danger: #ff4d4d;
    --danger-dim: rgba(255,77,77,0.1);
    --success: #3ddc84;
    --success-dim: rgba(61,220,132,0.1);
    --mono: 'JetBrains Mono', monospace;
    --sans: 'Syne', sans-serif;
    --radius: 10px;
    --radius-sm: 6px;
  }
  html, body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    min-height: 100vh;
    font-size: 15px;
  }
  body {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 3rem 1rem 4rem;
  }
  .container {
    width: 100%;
    max-width: 720px;
  }
  .header {
    margin-bottom: 2.5rem;
    display: flex;
    align-items: flex-start;
    gap: 1rem;
  }
  .header-icon {
    width: 44px;
    height: 44px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 2px;
  }
  .header-icon svg {
    width: 20px;
    height: 20px;
    stroke: var(--accent);
  }
  .header-text h1 {
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.5px;
    color: var(--text);
    line-height: 1;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .lab-badge {
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 1.5px;
    padding: 3px 7px;
    background: var(--accent-dim);
    color: var(--accent);
    border-radius: 4px;
    border: 1px solid rgba(232,255,71,0.2);
    vertical-align: middle;
  }
  .header-text p {
    font-size: 13px;
    color: var(--muted);
    margin-top: 6px;
    font-family: var(--mono);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 1.25rem;
    margin-bottom: 1rem;
  }
  .card-label {
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 1px;
    color: var(--muted);
    text-transform: uppercase;
    margin-bottom: 10px;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .card-label::before {
    content: '';
    display: inline-block;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
  }
  .input-row {
    display: flex;
    gap: 8px;
  }
  .url-input {
    flex: 1;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 10px 14px;
    font-family: var(--mono);
    font-size: 13px;
    color: var(--text);
    outline: none;
    transition: border-color .2s;
  }
  .url-input::placeholder { color: var(--muted); }
  .url-input:focus { border-color: var(--border-hover); }
  .fetch-btn {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 10px 18px;
    background: var(--accent);
    color: #0d0d0f;
    border: none;
    border-radius: var(--radius-sm);
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    transition: opacity .15s, transform .1s;
  }
  .fetch-btn:hover { opacity: 0.88; }
  .fetch-btn:active { transform: scale(0.97); }
  .fetch-btn svg {
    width: 14px;
    height: 14px;
    stroke: currentColor;
  }
  .chips-label {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    margin: 14px 0 8px;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .chip {
    padding: 4px 10px;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 20px;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    cursor: pointer;
    transition: all .15s;
  }
  .chip:hover {
    border-color: var(--border-hover);
    color: var(--text);
    background: rgba(255,255,255,0.05);
  }
  #result-area { display: none; }
  .result-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
  }
  .result-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .status-badge {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    padding: 3px 8px;
    border-radius: 4px;
  }
  .status-ok {
    background: var(--success-dim);
    color: var(--success);
    border: 1px solid rgba(61,220,132,0.2);
  }
  .status-err {
    background: var(--danger-dim);
    color: var(--danger);
    border: 1px solid rgba(255,77,77,0.2);
  }
  .meta-item {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .meta-item svg {
    width: 12px;
    height: 12px;
    stroke: currentColor;
  }
  .copy-btn {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    background: transparent;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    cursor: pointer;
    transition: all .15s;
  }
  .copy-btn:hover {
    border-color: var(--border-hover);
    color: var(--text);
  }
  .copy-btn svg {
    width: 12px;
    height: 12px;
    stroke: currentColor;
  }
  .result-box {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 14px;
    font-family: var(--mono);
    font-size: 12px;
    color: #aaaabc;
    max-height: 360px;
    overflow-y: auto;
    white-space: pre-wrap;
    word-break: break-all;
    line-height: 1.7;
  }
  .result-box::-webkit-scrollbar { width: 4px; }
  .result-box::-webkit-scrollbar-track { background: transparent; }
  .result-box::-webkit-scrollbar-thumb { background: var(--border-hover); border-radius: 2px; }
  .loading {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--muted);
    font-size: 12px;
  }
  .spinner {
    width: 14px;
    height: 14px;
    border: 2px solid var(--border-hover);
    border-top-color: var(--accent);
    border-radius: 50%;
    animation: spin .7s linear infinite;
    flex-shrink: 0;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .footer {
    margin-top: 2.5rem;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    text-align: center;
    border-top: 1px solid var(--border);
    padding-top: 1.25rem;
  }
  .warning-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    background: var(--danger-dim);
    border: 1px solid rgba(255,77,77,0.15);
    border-radius: var(--radius-sm);
    padding: 8px 12px;
    margin-bottom: 1rem;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--danger);
  }
  .warning-strip svg {
    width: 14px;
    height: 14px;
    stroke: currentColor;
    flex-shrink: 0;
  }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="header-icon">
      <svg viewBox="0 0 24 24" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="10"/>
        <line x1="2" y1="12" x2="22" y2="12"/>
        <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
      </svg>
    </div>
    <div class="header-text">
      <h1>SSRF Lab <span class="lab-badge">SECURE</span></h1>
      <p>// mitgasi: allowlist + block private IP</p>
    </div>
  </div>
  <div class="warning-strip">
    <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
      <line x1="12" y1="9" x2="12" y2="13"/>
      <line x1="12" y1="17" x2="12.01" y2="17"/>
    </svg>
    Hanya untuk tujuan edukasi dan pengujian keamanan yang sah
  </div>
  <div class="card">
    <div class="card-label">Target URL</div>
    <div class="input-row">
      <input
        type="text"
        id="url-input"
        class="url-input"
        placeholder="https://example.com"
        onkeydown="if(event.key==='Enter')doFetch()"
      />
      <button class="fetch-btn" onclick="doFetch()">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <line x1="22" y1="2" x2="11" y2="13"/>
          <polygon points="22 2 15 22 11 13 2 9 22 2"/>
        </svg>
        Fetch
      </button>
    </div>
    <div class="chips-label">// contoh cepat</div>
    <div class="chips">
      <span class="chip" onclick="setUrl('https://httpbin.org/get')">httpbin.org</span>
      <span class="chip" onclick="setUrl('https://jsonplaceholder.typicode.com/todos/1')">JSONPlaceholder</span>
      <span class="chip" onclick="setUrl('https://api.github.com')">GitHub API</span>
    </div>
  </div>
  <div id="result-area">
    <div class="card">
      <div class="result-header">
        <div class="result-meta">
          <div class="card-label" style="margin:0">Respons</div>
          <span id="status-badge" class="status-badge"></span>
          <span class="meta-item" id="meta-time">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"/>
              <polyline points="12 6 12 12 16 14"/>
            </svg>
            <span id="time-val"></span>
          </span>
        </div>
        <button class="copy-btn" onclick="copyResult()">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
          Salin
        </button>
      </div>
      <div id="result-box" class="result-box"></div>
    </div>
  </div>
  <div class="footer">ssrf-lab  ·  flask/python  ·  mitgasi aktif</div>
</div>
<script>
function setUrl(u) {
  document.getElementById('url-input').value = u;
  document.getElementById('url-input').focus();
}
async function doFetch() {
  const url = document.getElementById('url-input').value.trim();
  if (!url) return;
  const ra = document.getElementById('result-area');
  const rb = document.getElementById('result-box');
  const sb = document.getElementById('status-badge');
  const tv = document.getElementById('time-val');
  ra.style.display = 'block';
  rb.innerHTML = '<div class="loading"><div class="spinner"></div>mengambil data dari server...</div>';
  sb.textContent = '';
  sb.className = 'status-badge';
  tv.textContent = '';
  const t0 = performance.now();
  try {
    const resp = await fetch('/fetch?url=' + encodeURIComponent(url));
    const elapsed = Math.round(performance.now() - t0);
    tv.textContent = elapsed + 'ms';
    const txt = await resp.text();
    rb.textContent = txt || '(respons kosong)';
    sb.textContent = resp.status + ' ' + resp.statusText;
    sb.className = 'status-badge ' + (resp.ok ? 'status-ok' : 'status-err');
  } catch (e) {
    const elapsed = Math.round(performance.now() - t0);
    tv.textContent = elapsed + 'ms';
    rb.textContent = 'Error: ' + e.message;
    sb.textContent = 'Error';
    sb.className = 'status-badge status-err';
  }
}
function copyResult() {
  const txt = document.getElementById('result-box').textContent;
  navigator.clipboard.writeText(txt).then(() => {
    const btn = document.querySelector('.copy-btn');
    const orig = btn.innerHTML;
    btn.textContent = 'Tersalin!';
    setTimeout(() => { btn.innerHTML = orig; }, 1500);
  });
}
</script>
</body>
</html>'''
@app.route('/')
def index():
    return render_template_string(HTML)
@app.route('/fetch')
def fetch():
    url = request.args.get('url')
    if not url:
        return 'Parameter url diperlukan', 400
    safe, msg = is_safe_url(url)
    if not safe:
        return f'Diblokir: {msg}', 403
    try:
        resp = requests.get(url, timeout=5)
        return resp.text
    except requests.exceptions.Timeout:
        return 'Error: Timeout setelah 5 detik', 504
    except Exception as e:
        return f'Error: {str(e)}', 500
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
