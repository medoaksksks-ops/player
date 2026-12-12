const express = require('express');
const { chromium } = require('playwright');
const app = express();

app.use(express.json());

const CHROME_PATH = '/usr/bin/google-chrome-stable';

app.get('/', (req, res) => {
  res.send('VdoCipher Chrome + CDM Server is running');
});

// الـ Endpoint الرئيسي
app.post('/play', async (req, res) => {
  const { otp, playbackInfo } = req.body;

  if (!otp || !playbackInfo) {
    return res.status(400).json({ error: 'otp and playbackInfo required' });
  }

  const targetUrl = `https://player.vdocipher.com/v2/?otp=${otp}&playbackInfo=${playbackInfo}`;

  let browser;
  try {
    browser = await chromium.launch({
      executablePath: CHROME_PATH,
      headless: false, // مهم جداً عشان الـ CDM يشتغل أحسن
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--window-size=412,915',
        '--user-agent=Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36',
        // مهم جداً: مش بنعطل الـ component update عشان الـ CDM يتحمل
        // '--disable-component-update'  ← متعملوش
      ]
    });

    const context = await browser.newContext({
      viewport: { width: 412, height: 915 },
      userAgent: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36',
      extraHTTPHeaders: {
        'sec-ch-ua': '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        'sec-ch-ua-mobile': '?1',
        'sec-ch-ua-platform': '"Android"',
        'upgrade-insecure-requests': '1',
        'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
        'sec-fetch-site': 'cross-site',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-user': '?1',
        'sec-fetch-dest': 'iframe',
        'sec-fetch-storage-access': 'active',
        'referer': 'https://bassthalk.com/',
        'accept-language': 'ar-EG,ar;q=0.9,en-EG;q=0.8,en-US;q=0.7,en;q=0.6',
        'priority': 'u=0, i'
      },
      // مهم: نستخدم profile ثابت عشان الـ CDM يتسجل
      // في الإنتاج هنحط volume
    });

    const page = await context.newPage();

    // نجمع كل الـ network المهم
    const interesting = [];
    page.on('response', async (response) => {
      const url = response.url();
      if (
        url.includes('license') ||
        url.includes('widevine') ||
        url.includes('.mpd') ||
        url.includes('vdocipher') ||
        url.includes('otp')
      ) {
        try {
          const status = response.status();
          const headers = response.headers();
          let body = null;
          try { body = await response.text(); } catch {}
          interesting.push({ url, status, headers, body: body?.slice(0, 2000) });
        } catch {}
      }
    });

    console.log('Navigating to player...');
    await page.goto(targetUrl, { waitUntil: 'networkidle', timeout: 60000 });

    // نستنى شوية عشان الـ player يحمل الـ CDM ويعمل license request
    await page.waitForTimeout(15000);

    // نتحقق إن الـ Widevine شغال
    const widevineStatus = await page.evaluate(async () => {
      try {
        const config = [{
          initDataTypes: ['cenc'],
          videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }]
        }];
        const access = await navigator.requestMediaKeySystemAccess('com.widevine.alpha', config);
        return { supported: true, keySystem: access.keySystem };
      } catch (e) {
        return { supported: false, error: e.message };
      }
    });

    const title = await page.title();
    const content = await page.content();

    await browser.close();

    res.json({
      success: true,
      widevine: widevineStatus,
      title,
      interestingRequests: interesting,
      note: 'لو widevine.supported = true يبقى الـ CDM شغال تمام'
    });

  } catch (err) {
    if (browser) await browser.close();
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
