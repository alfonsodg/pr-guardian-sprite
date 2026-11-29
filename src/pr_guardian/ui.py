"""Minimalist web dashboard served by the Sprite for live demos."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PR Chaos & Security Guardian — Fly.io Sprite</title>
  <style>
    :root {
      --bg: #0b1020; --card: #131a2e; --border: #253052;
      --text: #e6ecff; --muted: #93a1c6; --accent: #7c5cff;
      --pass: #22c55e; --warn: #f59e0b; --block: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: ui-sans-serif, system-ui, sans-serif;
      background: var(--bg); color: var(--text); padding: 2rem;
    }
    .wrap { max-width: 960px; margin: 0 auto; }
    .header {
      display: flex; justify-content: space-between;
      align-items: center; gap: 1rem; flex-wrap: wrap;
    }
    .badge {
      padding: .35rem .75rem; border-radius: 999px; font-size: .8rem;
      background: rgba(124, 92, 255, .15); border: 1px solid var(--accent); color: #c4b5fd;
    }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 1.25rem; margin-top: 1.25rem;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: .75rem;
    }
    input, button {
      width: 100%; padding: .65rem .8rem; border-radius: 8px;
      border: 1px solid var(--border); background: #0d1324; color: var(--text);
    }
    button {
      background: var(--accent); border: none; font-weight: 600; cursor: pointer;
    }
    button:hover { opacity: .92; }
    .verdict { font-weight: 700; padding: .2rem .55rem; border-radius: 6px; font-size: .78rem; }
    .PASS { background: rgba(34,197,94,.18); color: var(--pass); }
    .WARN { background: rgba(245,158,11,.18); color: var(--warn); }
    .BLOCK { background: rgba(239,68,68,.18); color: var(--block); }
    table { width: 100%; border-collapse: collapse; margin-top: .75rem; font-size: .9rem; }
    th, td { text-align: left; padding: .6rem; border-bottom: 1px solid var(--border); }
    .muted { color: var(--muted); font-size: .88rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1 style="margin:0;">🛡️ PR Chaos &amp; Security Guardian</h1>
        <p class="muted" style="margin:.35rem 0 0;">
          Running on Fly.io Sprites • Zero-credential GitHub Connector Gateway
        </p>
      </div>
      <span class="badge" id="modeBadge">Checking Sprite mode...</span>
    </div>

    <div class="card">
      <h3 style="margin-top:0;">Run Live PR Audit</h3>
      <form id="auditForm" class="grid">
        <input id="owner" placeholder="GitHub owner (e.g. alfonsodg)" required />
        <input id="repo" placeholder="Repo name" required />
        <input id="prNumber" type="number" min="1" placeholder="PR #" required />
        <button type="submit">Audit PR via Connector</button>
      </form>
      <p id="statusMsg" class="muted" style="margin-bottom:0;"></p>
    </div>

    <div class="card">
      <h3 style="margin-top:0;">Persistent Audit History (Sprite Filesystem)</h3>
      <table>
        <thead>
          <tr><th>PR</th><th>Title</th><th>Verdict</th><th>Findings</th><th>Gateway Mode</th></tr>
        </thead>
        <tbody id="historyBody"></tbody>
      </table>
    </div>
  </div>
  <script>
    async function loadStatus() {
      const h = await fetch('/health').then(r => r.json());
      document.getElementById('modeBadge').textContent = `Mode: ${h.credential_mode}`;
      const audits = await fetch('/api/v1/audits').then(r => r.json());
      const tbody = document.getElementById('historyBody');
      tbody.innerHTML = audits.map(a => `
        <tr>
          <td>${a.owner}/${a.repo}#${a.pr_number}</td>
          <td>${a.pr_title}</td>
          <td><span class="verdict ${a.verdict}">${a.verdict}</span></td>
          <td>${a.findings.length}</td>
          <td class="muted">${a.gateway_mode}</td>
        </tr>
      `).join('') || '<tr><td colspan="5" class="muted">No audits recorded yet.</td></tr>';
    }
    document.getElementById('auditForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = document.getElementById('statusMsg');
      msg.textContent = 'Auditing PR through Sprite Connector Gateway...';
      const payload = {
        owner: document.getElementById('owner').value.trim(),
        repo: document.getElementById('repo').value.trim(),
        pr_number: Number(document.getElementById('prNumber').value),
        post_comment: true
      };
      const resp = await fetch('/api/v1/audit', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
      });
      const data = await resp.json();
      msg.textContent = resp.ok
        ? `Done: ${data.verdict} (${data.findings.length} findings)`
        : `Error: ${data.detail}`;
      await loadStatus();
    });
    loadStatus();
  </script>
</body>
</html>
"""
