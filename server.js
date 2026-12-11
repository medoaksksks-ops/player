const express = require('express');
const puppeteer = require('puppeteer-core');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const CHROME_PATH = process.env.CHROME_PATH || '/usr/bin/google-chrome-stable';

const TARGET_URL = 'https://player.vdocipher.com/v2/?otp=20160313versUSE3231Bhd4qOcHQPAi8vXQocMbgmrTR7avsS5ylk567OfFyTLn4&playbackInfo=eyJ2aWRlb0lkIjoiNDJhOTExMjFjMzgxNDUwMzgzNDA1OTZhZjkxODIwMmUifQ==';

const HEADERS = {
  'sec-ch-ua': '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
  'sec-ch-ua-mobile': '?1',
  'sec-ch-ua-platform': '"Android"',
  'upgrade-insecure-requests': '1',
  'user-agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36',
  'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
  'sec-fetch-site': 'cross-site',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-user': '?1',
  'sec-fetch-dest': 'iframe',
  'referer': 'https://mrredaelfarouk.com/',
  'accept-language': 'ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7'
};

let browser = null;
let page = null;
let lastError = null;
let isPlaying = false;

async function launchBrowser() {
  if (browser) return browser;

  const args = [
    '--no-sandbox',
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--autoplay-policy=no-user-gesture-required',
    '--disable-web-security',
    '--window-size=412,915'
  ];

  browser = await puppeteer.launch({
    executablePath: fs.existsSync(CHROME_PATH) ? CHROME_PATH : undefined,
    headless: 'new',
    args,
    defaultViewport: {
      width: 412,
      height: 915,
      isMobile: true,
      hasTouch: true,
      deviceScaleFactor: 2.6
    },
    ignoreHTTPSErrors: true
  });

  console.log('[browser] launched');
  return browser;
}

async function openPlayer() {
  try {
    const b = await launchBrowser();
    if (page) {
      try { await page.close(); } catch (_) {}
    }

    page = await b.newPage();
    await page.setExtraHTTPHeaders(HEADERS);
    await page.setUserAgent(HEADERS['user-agent']);

    await page.emulate({
      viewport: { width: 412, height: 915, isMobile: true, hasTouch: true, deviceScaleFactor: 2.6 },
      userAgent: HEADERS['user-agent']
    });

    await page.setRequestInterception(true);
    page.on('request', req => {
      const h = { ...req.headers(), ...HEADERS };
      req.continue({ headers: h });
    });

    page.on('console', msg => console.log(`[page] ${msg.text()}`));

    console.log('[player] opening...');
    await page.goto(TARGET_URL, { waitUntil: 'networkidle2', timeout: 60000 });

    // محاولة تشغيل الفيديو تلقائيًا
    await page.evaluate(() => {
      const v = document.querySelector('video');
      if (v) {
        v.muted = true;
        v.play().catch(() => {});
      }
    }).catch(() => {});

    isPlaying = true;
    lastError = null;
    console.log('[player] ready');
    return true;
  } catch (err) {
    lastError = err.message;
    isPlaying = false;
    console.error('[player] error:', err.message);
    return false;
  }
}

const app = express();
app.use(express.json());

// الصفحة الرئيسية — واجهة تشغيل كاملة
app.get('/', async (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
  <title>VdoCipher Player</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0b0b0b;
      color: #eee;
      font-family: system-ui, -apple-system, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      padding: 14px 16px;
      background: #161616;
      border-bottom: 1px solid #222;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    header h1 { font-size: 16px; font-weight: 600; }
    .status {
      font-size: 12px;
      padding: 4px 10px;
      border-radius: 20px;
      background: #222;
    }
    .status.on { background: #14532d; color: #4ade80; }
    .status.off { background: #450a0a; color: #f87171; }
    .player-box {
      flex: 1;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 12px;
      gap: 12px;
    }
    .screen {
      width: 100%;
      max-width: 420px;
      aspect-ratio: 9/16;
      background: #111;
      border-radius: 12px;
      overflow: hidden;
      border: 1px solid #333;
      position: relative;
    }
    .screen img {
      width: 100%;
      height: 100%;
      object-fit: contain;
      display: block;
    }
    .controls {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: center;
      max-width: 420px;
      width: 100%;
    }
    button {
      flex: 1;
      min-width: 110px;
      padding: 12px 8px;
      border: none;
      border-radius: 10px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      background: #2563eb;
      color: white;
    }
    button:active { transform: scale(0.97); }
    button.secondary { background: #333; }
    button.danger { background: #b91c1c; }
    .info {
      width: 100%;
      max-width: 420px;
      background: #161616;
      border-radius: 10px;
      padding: 12px;
      font-size: 13px;
      line-height: 1.5;
      border: 1px solid #222;
    }
    .info b { color: #94a3b8; }
    footer {
      text-align: center;
      padding: 10px;
      font-size: 11px;
      color: #555;
    }
  </style>
</head>
<body>
  <header>
    <h1>VdoCipher Player</h1>
    <div id="status" class="status off">جاري التحميل...</div>
  </header>

  <div class="player-box">
    <div class="screen">
      <img id="mirror" src="/screenshot?t=${Date.now()}" alt="مراية اللاعب">
    </div>

    <div class="controls">
      <button onclick="refreshPlayer()">تشغيل / تحديث</button>
      <button class="secondary" onclick="refreshMirror()">تحديث المراية</button>
      <button class="secondary" onclick="openRaw()">فتح الخام</button>
      <button class="danger" onclick="forceRestart()">إعادة تشغيل كامل</button>
    </div>

    <div class="info">
      <div><b>الحالة:</b> <span id="info-status">-</span></div>
      <div><b>آخر خطأ:</b> <span id="info-error">لا يوجد</span></div>
      <div style="margin-top:8px;color:#64748b;font-size:12px">
        المراية بتتحدث كل 3 ثواني تلقائيًا. اضغط "تشغيل / تحديث" لو الفيديو واقف.
      </div>
    </div>
  </div>

  <footer>Railway • Headless Chrome • VdoCipher</footer>

  <script>
    async function updateStatus() {
      try {
        const r = await fetch('/health');
        const d = await r.json();
        const el = document.getElementById('status');
        const info = document.getElementById('info-status');
        if (d.player === 'open') {
          el.textContent = 'شغال';
          el.className = 'status on';
          info.textContent = 'اللاعب مفتوح داخل Chrome';
        } else {
          el.textContent = 'واقف';
          el.className = 'status off';
          info.textContent = 'اللاعب مش مفتوح';
        }
        document.getElementById('info-error').textContent = d.lastError || 'لا يوجد';
      } catch (e) {
        document.getElementById('status').textContent = 'خطأ اتصال';
      }
    }

    function refreshMirror() {
      const img = document.getElementById('mirror');
      img.src = '/screenshot?t=' + Date.now();
    }

    async function refreshPlayer() {
      document.getElementById('status').textContent = 'جاري التشغيل...';
      await fetch('/play');
      setTimeout(() => {
        refreshMirror();
        updateStatus();
      }, 2500);
    }

    async function forceRestart() {
      document.getElementById('status').textContent = 'إعادة تشغيل...';
      await fetch('/restart');
      setTimeout(() => {
        refreshMirror();
        updateStatus();
      }, 4000);
    }

    function openRaw() {
      window.open('/content', '_blank');
    }

    // تحديث تلقائي للمراية كل 3 ثواني
    setInterval(refreshMirror, 3000);
    setInterval(updateStatus, 5000);
    updateStatus();
  </script>
</body>
</html>`);
});

// صحة السيرفر
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    chrome: browser ? 'running' : 'idle',
    player: page ? 'open' : 'closed',
    isPlaying,
    lastError,
    time: new Date().toISOString()
  });
});

// تشغيل / تحديث اللاعب
app.get('/play', async (req, res) => {
  const ok = await openPlayer();
  res.json({ ok, message: ok ? 'player opened' : 'failed', error: lastError });
});

// إعادة تشغيل كاملة
app.get('/restart', async (req, res) => {
  try {
    if (page) await page.close().catch(() => {});
    if (browser) await browser.close().catch(() => {});
    browser = null;
    page = null;
    await openPlayer();
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// المراية (سكرين شوت)
app.get('/screenshot', async (req, res) => {
  try {
    if (!page) await openPlayer();
    const buf = await page.screenshot({
      type: 'jpeg',
      quality: 75,
      fullPage: false
    });
    res.set('Content-Type', 'image/jpeg');
    res.set('Cache-Control', 'no-store');
    res.send(buf);
  } catch (err) {
    res.status(500).send('screenshot failed');
  }
});

// المحتوى الخام
app.get('/content', async (req, res) => {
  try {
    if (!page) await openPlayer();
    const html = await page.content();
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    res.status(500).send(err.message);
  }
});

// إغلاق نظيف
process.on('SIGTERM', async () => {
  if (page) await page.close().catch(() => {});
  if (browser) await browser.close().catch(() => {});
  process.exit(0);
});

async function start() {
  await launchBrowser();
  await openPlayer();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[server] running on :${PORT}`);
  });
}

start().catch(err => {
  console.error(err);
  process.exit(1);
});
