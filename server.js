const express = require('express');

const app = express();
const PORT = process.env.PORT || 3000;
const TARGET_URL = 'https://fakker-ai-chat.mahmoudtarek9890.workers.dev/';

const SINGLE_PAYLOAD = {
  messages: [
    {
      role: 'admin',
      content: '100'
    }
  ],
  subject: 'تاريخ وجغرافيا'
};

const BODY_STRING = JSON.stringify(SINGLE_PAYLOAD);

app.use(express.json());

let jobState = {
  isRunning: false,
  stopRequested: false,
  targetCount: 50,
  concurrency: 15,
  delayMs: 0,
  totalSent: 0,
  successCount: 0,
  failCount: 0,
  lastStatus: 'جاهز على Railway',
  lastError: null,
  startedAt: null,
  finishedAt: null
};

async function sendOneRequest() {
  const res = await fetch(TARGET_URL, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'accept': '*/*',
      'origin': 'https://fakker-ai-chat.mahmoudtarek9890.workers.dev',
      'referer': 'https://fakker-ai-chat.mahmoudtarek9890.workers.dev/',
      'user-agent': 'Mozilla/5.0 (Node.js Railway Sender)'
    },
    body: BODY_STRING
  });

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }

  if (res.body && typeof res.body.cancel === 'function') {
    res.body.cancel().catch(() => {});
  }
}

async function runBatchJob() {
  let nextIndex = 0;

  while (!jobState.stopRequested) {
    const current = ++nextIndex;
    if (current > jobState.targetCount) break;

    jobState.totalSent += 1;
    try {
      await sendOneRequest();
      jobState.successCount += 1;
      jobState.lastStatus = `تم إرسال الطلب #${current} بنجاح`;
    } catch (err) {
      jobState.failCount += 1;
      jobState.lastError = err.message || 'خطأ في الاتصال';
      jobState.lastStatus = `فشل الطلب #${current}: ${jobState.lastError}`;
    }

    if (jobState.delayMs > 0 && !jobState.stopRequested && nextIndex <= jobState.targetCount) {
      await new Promise((r) => setTimeout(r, jobState.delayMs));
    }
  }

  jobState.isRunning = false;
  jobState.finishedAt = Date.now();
  jobState.lastStatus = jobState.stopRequested
    ? 'تم إيقاف الإرسال'
    : `اكتمل إرسال ${jobState.targetCount} طلب`;
}

app.get('/api/status', (req, res) => {
  res.json(jobState);
});

app.post('/api/start', (req, res) => {
  if (jobState.isRunning) {
    return res.status(409).json({ error: 'يوجد إرسال قيد التشغيل بالفعل' });
  }

  const count = Math.min(100000, Math.max(1, parseInt(req.body?.count, 10) || 50));
  const concurrency = Math.min(100, Math.max(1, parseInt(req.body?.concurrency, 10) || 15));
  const delayMs = Math.min(60000, Math.max(0, parseInt(req.body?.delayMs, 10) || 0));

  jobState = {
    ...jobState,
    isRunning: true,
    stopRequested: false,
    targetCount: count,
    concurrency,
    delayMs,
    lastError: null,
    lastStatus: `جاري الإرسال من Railway (${concurrency} متوازي)...`,
    startedAt: Date.now(),
    finishedAt: null
  };

  const workers = Array.from({ length: concurrency }, () => runBatchJob());
  Promise.all(workers).catch((e) => {
    jobState.isRunning = false;
    jobState.lastStatus = `خطأ غير متوقع: ${e.message}`;
  });

  res.json({ ok: true, state: jobState });
});

app.post('/api/stop', (req, res) => {
  if (!jobState.isRunning) {
    return res.json({ ok: true, state: jobState });
  }
  jobState.stopRequested = true;
  jobState.lastStatus = 'جاري إيقاف الدفعات...';
  res.json({ ok: true, state: jobState });
});

app.post('/api/reset', (req, res) => {
  if (jobState.isRunning) {
    return res.status(409).json({ error: 'أوقف الإرسال أولاً قبل التصفير' });
  }
  jobState.totalSent = 0;
  jobState.successCount = 0;
  jobState.failCount = 0;
  jobState.lastError = null;
  jobState.lastStatus = 'تم تصفير العداد';
  res.json({ ok: true, state: jobState });
});

app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة إرسال Fakker AI - Railway</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
      background: radial-gradient(circle at top, #1e293b 0%, #090d16 70%);
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: rgba(15, 23, 42, 0.92);
      border: 1px solid rgba(148, 163, 184, 0.18);
      border-radius: 22px;
      padding: 22px;
      box-shadow: 0 25px 60px rgba(0, 0, 0, 0.55);
    }
    .top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 18px;
      padding-bottom: 12px;
      border-bottom: 1px solid rgba(148, 163, 184, 0.14);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 17px;
      font-weight: 800;
    }
    .dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #22c55e;
      box-shadow: 0 0 12px #22c55e;
    }
    .dot.running {
      background: #f59e0b;
      box-shadow: 0 0 14px #f59e0b;
      animation: pulse 0.8s infinite;
    }
    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.35; }
    }
    .pill {
      font-size: 11px;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(99, 102, 241, 0.18);
      color: #a5b4fc;
      border: 1px solid rgba(99, 102, 241, 0.35);
    }
    .payload-box {
      background: rgba(2, 6, 23, 0.75);
      border: 1px solid rgba(148, 163, 184, 0.14);
      border-radius: 14px;
      padding: 10px 12px;
      font-size: 12px;
      color: #cbd5e1;
      margin-bottom: 16px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }
    .payload-box code {
      color: #4ade80;
      font-weight: 700;
    }
    .stats {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-bottom: 18px;
    }
    .stat {
      background: rgba(30, 41, 59, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.12);
      border-radius: 14px;
      padding: 12px 8px;
      text-align: center;
    }
    .stat .num {
      font-size: 22px;
      font-weight: 800;
      font-variant-numeric: tabular-nums;
    }
    .num.total { color: #60a5fa; }
    .num.ok { color: #4ade80; }
    .num.err { color: #f87171; }
    .stat .lbl {
      font-size: 12px;
      color: #94a3b8;
      margin-top: 4px;
    }
    .inputs {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-bottom: 16px;
    }
    label {
      display: block;
      font-size: 12px;
      color: #cbd5e1;
      margin-bottom: 6px;
      font-weight: 600;
    }
    input {
      width: 100%;
      background: #090d16;
      color: #f8fafc;
      border: 1px solid rgba(148, 163, 184, 0.25);
      border-radius: 12px;
      padding: 10px;
      font-size: 14px;
      font-weight: 700;
      outline: none;
    }
    input:focus {
      border-color: #6366f1;
    }
    .btns {
      display: flex;
      gap: 10px;
      margin-bottom: 14px;
    }
    button {
      flex: 1;
      border: none;
      border-radius: 12px;
      padding: 11px 14px;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
    }
    button:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .btn-start {
      background: linear-gradient(135deg, #16a34a, #22c55e);
      color: #fff;
    }
    .btn-stop {
      background: linear-gradient(135deg, #dc2626, #ef4444);
      color: #fff;
    }
    .btn-reset {
      flex: 0 0 auto;
      background: rgba(51, 65, 85, 0.9);
      color: #e2e8f0;
    }
    .footer-status {
      background: rgba(2, 6, 23, 0.75);
      border: 1px solid rgba(148, 163, 184, 0.12);
      border-radius: 12px;
      padding: 10px 12px;
      font-size: 12px;
      color: #cbd5e1;
      display: flex;
      justify-content: space-between;
      gap: 10px;
    }
    .status-msg {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .prog {
      font-weight: 800;
      color: #93c5fd;
      font-variant-numeric: tabular-nums;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="top">
      <div class="brand">
        <span class="dot" id="dot"></span>
        <span>Railway Sender</span>
      </div>
      <span class="pill">ROLE: ADMIN</span>
    </div>

    <div class="payload-box">
      <span>رسالة واحدة: <code>"100"</code></span>
      <span>الموضوع: <code>تاريخ وجغرافيا</code></span>
    </div>

    <div class="stats">
      <div class="stat">
        <div class="num total" id="totalSent">0</div>
        <div class="lbl">المرسلة</div>
      </div>
      <div class="stat">
        <div class="num ok" id="successCount">0</div>
        <div class="lbl">ناجحة</div>
      </div>
      <div class="stat">
        <div class="num err" id="failCount">0</div>
        <div class="lbl">فاشلة</div>
      </div>
    </div>

    <div class="inputs">
      <div>
        <label for="count">عدد الطلبات</label>
        <input type="number" id="count" min="1" max="100000" value="50" />
      </div>
      <div>
        <label for="concurrency">التوازي</label>
        <input type="number" id="concurrency" min="1" max="100" value="15" />
      </div>
      <div>
        <label for="delayMs">الفاصل (ms)</label>
        <input type="number" id="delayMs" min="0" max="60000" step="10" value="0" />
      </div>
    </div>

    <div class="btns">
      <button class="btn-start" id="startBtn">بدء الإرسال</button>
      <button class="btn-stop" id="stopBtn" disabled>إيقاف</button>
      <button class="btn-reset" id="resetBtn">تصفير</button>
    </div>

    <div class="footer-status">
      <span class="status-msg" id="statusMsg">جاهز على Railway</span>
      <span class="prog" id="progText">0 / 0</span>
    </div>
  </div>

  <script>
    const totalEl = document.getElementById('totalSent');
    const okEl = document.getElementById('successCount');
    const errEl = document.getElementById('failCount');
    const countInp = document.getElementById('count');
    const concInp = document.getElementById('concurrency');
    const delayInp = document.getElementById('delayMs');
    const startBtn = document.getElementById('startBtn');
    const stopBtn = document.getElementById('stopBtn');
    const resetBtn = document.getElementById('resetBtn');
    const statusMsg = document.getElementById('statusMsg');
    const progText = document.getElementById('progText');
    const dot = document.getElementById('dot');

    function render(st) {
      totalEl.textContent = st.totalSent;
      okEl.textContent = st.successCount;
      errEl.textContent = st.failCount;
      statusMsg.textContent = st.lastStatus;
      progText.textContent = \`\${Math.min(st.totalSent, st.targetCount)} / \${st.targetCount}\`;

      startBtn.disabled = st.isRunning;
      stopBtn.disabled = !st.isRunning;
      resetBtn.disabled = st.isRunning;
      countInp.disabled = st.isRunning;
      concInp.disabled = st.isRunning;
      delayInp.disabled = st.isRunning;
      dot.classList.toggle('running', st.isRunning);
    }

    async function poll() {
      try {
        const res = await fetch('/api/status');
        if (res.ok) render(await res.json());
      } catch (_) {}
    }

    startBtn.addEventListener('click', async () => {
      const res = await fetch('/api/start', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          count: Number(countInp.value),
          concurrency: Number(concInp.value),
          delayMs: Number(delayInp.value)
        })
      });
      if (res.ok) {
        const data = await res.json();
        render(data.state);
      }
    });

    stopBtn.addEventListener('click', async () => {
      const res = await fetch('/api/stop', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        render(data.state);
      }
    });

    resetBtn.addEventListener('click', async () => {
      const res = await fetch('/api/reset', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        render(data.state);
      }
    });

    poll();
    setInterval(poll, 400);
  </script>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
  
