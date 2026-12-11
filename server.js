// server.js
// Node.js 20+ | Puppeteer-core + Chrome latest | Railway ready
// Purpose: Serve the exact VdoCipher player request through a real Chrome environment
// so the player sees a trusted Chromium context and starts playback.

const express = require('express');
const puppeteer = require('puppeteer-core');
const { execSync } = require('child_process');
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
  'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
  'sec-fetch-site': 'cross-site',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-user': '?1',
  'sec-fetch-dest': 'iframe',
  'sec-fetch-storage-access': 'active',
  'referer': 'https://mrredaelfarouk.com/',
  'accept-encoding': 'gzip, deflate, br, zstd',
  'accept-language': 'ar-EG,ar;q=0.9,en-EG;q=0.8,en-US;q=0.7,en;q=0.6',
  'priority': 'u=0, i'
};

let browser = null;
let page = null;

async function ensureChrome() {
  // Railway / Nixpacks path — install latest stable Chrome if missing
  try {
    if (!fs.existsSync(CHROME_PATH)) {
      console.log('[chrome] installing google-chrome-stable ...');
      execSync('wget -q -O - https://dl.google.com/linux/linux_signing_key.pub | apt-key add -', { stdio: 'inherit' });
      execSync('echo "deb [arch=amd64] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list', { stdio: 'inherit' });
      execSync('apt-get update && apt-get install -y google-chrome-stable', { stdio: 'inherit' });
    }
    const version = execSync(`${CHROME_PATH} --version`).toString().trim();
    console.log(`[chrome] ready → ${version}`);
  } catch (err) {
    console.error('[chrome] install failed, falling back to puppeteer bundled chromium');
  }
}

async function launchBrowser() {
  if (browser) return browser;

  await ensureChrome();

  browser = await puppeteer.launch({
    executablePath: fs.existsSync(CHROME_PATH) ? CHROME_PATH : undefined,
    headless: 'new',
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-web-security',
      '--allow-running-insecure-content',
      '--autoplay-policy=no-user-gesture-required',
      '--use-fake-ui-for-media-stream',
      '--use-fake-device-for-media-stream',
      '--enable-features=NetworkService,NetworkServiceInProcess',
      '--disable-features=IsolateOrigins,site-per-process',
      '--window-size=412,915' // Android mobile viewport
    ],
    defaultViewport: {
      width: 412,
      height: 915,
      isMobile: true,
      hasTouch: true,
      deviceScaleFactor: 2.625
    },
    ignoreHTTPSErrors: true
  });

  console.log('[browser] launched');
  return browser;
}

async function openPlayer() {
  const b = await launchBrowser();
  if (page) {
    try { await page.close(); } catch (_) {}
  }

  page = await b.newPage();

  // Apply exact headers
  await page.setExtraHTTPHeaders(HEADERS);
  await page.setUserAgent(HEADERS['user-agent']);

  // Emulate Android Chrome fully
  await page.emulate({
    viewport: {
      width: 412,
      height: 915,
      isMobile: true,
      hasTouch: true,
      deviceScaleFactor: 2.625
    },
    userAgent: HEADERS['user-agent']
  });

  // Intercept and force headers on every request
  await page.setRequestInterception(true);
  page.on('request', (req) => {
    const headers = { ...req.headers(), ...HEADERS };
    req.continue({ headers });
  });

  // Log console & network for diagnostics
  page.on('console', msg => console.log(`[page] ${msg.type()}: ${msg.text()}`));
  page.on('response', res => {
    if (res.url().includes('vdocipher') || res.url().includes('video')) {
      console.log(`[net] ${res.status()} ${res.url().slice(0, 120)}`);
    }
  });

  console.log('[player] navigating to VdoCipher ...');
  await page.goto(TARGET_URL, {
    waitUntil: 'networkidle2',
    timeout: 60000
  });

  // Wait for player to initialize
  await page.waitForSelector('video, iframe, #vdo-player, .vdo-player', { timeout: 30000 }).catch(() => {
    console.warn('[player] selector not found — continuing anyway');
  });

  // Force play if possible
  try {
    await page.evaluate(() => {
      const video = document.querySelector('video');
      if (video) {
        video.muted = true;
        video.play().catch(() => {});
      }
    });
  } catch (_) {}

  console.log('[player] ready');
  return page;
}

const app = express();
app.use(express.json());

// Health
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    chrome: browser ? 'running' : 'idle',
    player: page ? 'open' : 'closed',
    time: new Date().toISOString()
  });
});

// Force open / refresh player
app.get('/play', async (req, res) => {
  try {
    await openPlayer();
    res.json({ ok: true, message: 'player opened with exact headers + Chrome' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Screenshot of current player state
app.get('/screenshot', async (req, res) => {
  try {
    if (!page) await openPlayer();
    const buf = await page.screenshot({ type: 'jpeg', quality: 80, fullPage: false });
    res.set('Content-Type', 'image/jpeg');
    res.send(buf);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Stream the HTML content that Chrome sees
app.get('/content', async (req, res) => {
  try {
    if (!page) await openPlayer();
    const html = await page.content();
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Proxy any path through the Chrome page context (advanced)
app.get('/proxy/*', async (req, res) => {
  try {
    if (!page) await openPlayer();
    const target = req.params[0];
    const result = await page.evaluate(async (url) => {
      const r = await fetch(url, { credentials: 'include' });
      const text = await r.text();
      return { status: r.status, body: text, headers: Object.fromEntries(r.headers) };
    }, target);
    res.status(result.status).send(result.body);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Main entry — keep player alive and serve status page
app.get('/', async (req, res) => {
  try {
    if (!page) await openPlayer();
    res.send(`
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VdoCipher Player Server</title>
  <style>
    body { font-family: system-ui; background: #0f0f0f; color: #e0e0e0; padding: 2rem; text-align: center; }
    a { color: #4ade80; margin: 0 1rem; }
    .status { margin: 2rem 0; font-size: 1.2rem; }
  </style>
</head>
<body>
  <h1>VdoCipher Headless Chrome Server</h1>
  <div class="status">Player is running inside real Chrome</div>
  <a href="/play">Refresh Player</a>
  <a href="/screenshot">Screenshot</a>
  <a href="/content">Raw Content</a>
  <a href="/health">Health</a>
</body>
</html>`);
  } catch (err) {
    res.status(500).send(`Error: ${err.message}`);
  }
});

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('[shutdown] closing browser...');
  if (page) await page.close().catch(() => {});
  if (browser) await browser.close().catch(() => {});
  process.exit(0);
});

async function start() {
  await launchBrowser();
  await openPlayer();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[server] listening on 0.0.0.0:${PORT}`);
    console.log('[server] ALPHA يعمل — player ready');
  });
}

start().catch(err => {
  console.error('[fatal]', err);
  process.exit(1);
});
