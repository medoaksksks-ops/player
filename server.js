const express = require('express');
const http = require('node:http');

const app = express();
const PORT = process.env.PORT || 3000;

const BASE_ORIGIN = 'https://drosak-app.pages.dev';
const DEFAULT_COOKIE =
  'dd=9f09b494925579a295ced39436fcd73bceea; ds=1a03973065ef9b12ca4f6edc1bdf4d32dd404e069b4bac76';
const COOKIE_HEADER = process.env.DROSAK_COOKIE || DEFAULT_COOKIE;

const BASE_HEADERS = {
  'sec-ch-ua-platform': '"Android"',
  'user-agent':
    'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36',
  'sec-ch-ua': '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
  'content-type': 'application/json',
  'sec-ch-ua-mobile': '?1',
  accept: '*/*',
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'cors',
  'sec-fetch-dest': 'empty',
  'accept-language': 'ar-EG,ar;q=0.9,en-EG;q=0.8,en-US;q=0.7,en;q=0.6',
  cookie: COOKIE_HEADER
};

// CORS مفتوح لأي موقع أو تطبيق خارجي
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With, Accept, Origin');
  res.setHeader('Access-Control-Expose-Headers', '*');
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

app.use(express.json());

// كاش + تحكم في التزامن لتقليل الضغط على المصدر
const cache = new Map(); // key -> { expiresAt, data }
const TTL_MS = 5 * 60 * 1000;
const PLAY_TTL_MS = 10 * 60 * 1000;

const MAX_CONCURRENT = 3;
let activeRequests = 0;
const waitQueue = [];

async function runLimited(fn) {
  if (activeRequests >= MAX_CONCURRENT) {
    await new Promise((resolve) => waitQueue.push(resolve));
  }
  activeRequests++;
  try {
    return await fn();
  } finally {
    activeRequests--;
    const next = waitQueue.shift();
    if (next) next();
  }
}

function resolveUrl(pathOrUrl, base = BASE_ORIGIN) {
  if (!pathOrUrl) return '';
  if (/^https?:\/\//i.test(pathOrUrl)) return pathOrUrl;
  return `${base}/${String(pathOrUrl).replace(/^\/+/, '')}`;
}

async function drosakFetch(pathWithQuery, options = {}) {
  return runLimited(async () => {
    const url = `${BASE_ORIGIN}${pathWithQuery}`;
    const headers = { ...BASE_HEADERS, ...(options.headers || {}) };

    if (options.method === 'POST') {
      headers.origin = BASE_ORIGIN;
      headers.referer = `${BASE_ORIGIN}/`;
    }

    const res = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body: options.body
    });

    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      throw new Error(`رد غير صالح من المصدر (HTTP ${res.status})`);
    }

    if (!res.ok || json?.ok === false) {
      throw new Error(json?.error || `فشل الطلب من المصدر (HTTP ${res.status})`);
    }

    return json;
  });
}

async function cachedGet(cacheKey, pathWithQuery, forceRefresh = false, ttl = TTL_MS) {
  const now = Date.now();
  const hit = cache.get(cacheKey);
  if (!forceRefresh && hit && hit.expiresAt > now) {
    return hit.data;
  }

  const data = await drosakFetch(pathWithQuery, { method: 'GET' });
  cache.set(cacheKey, { expiresAt: now + ttl, data });
  return data;
}

// استخراج master.m3u8 من صفحة embed بتاعة Vidmoly
async function extractMasterM3u8FromEmbed(embedUrl) {
  const res = await runLimited(() =>
    fetch(embedUrl, {
      headers: {
        'user-agent': BASE_HEADERS['user-agent'],
        referer: `${BASE_ORIGIN}/`,
        accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'accept-language': BASE_HEADERS['accept-language']
      }
    })
  );

  if (!res.ok) {
    throw new Error(`تعذر فتح صفحة المشغل (HTTP ${res.status})`);
  }

  const html = await res.text();
  const matches = [...html.matchAll(/https?:\/\/[^\s"'<>\\]+\.m3u8[^\s"'<>\\]*/gi)].map((m) =>
    m[0].replace(/\\u0026/g, '&').replace(/\\\//g, '/')
  );

  if (!matches.length) {
    return { embedUrl, masterUrl: null, streams: [] };
  }

  const masterUrl = matches.find((u) => u.includes('master.m3u8')) || matches[0];
  let streams = [];

  try {
    const m3u8Res = await fetch(masterUrl, {
      headers: {
        'user-agent': BASE_HEADERS['user-agent'],
        origin: BASE_ORIGIN,
        referer: 'https://vidmoly.biz/'
      }
    });
    if (m3u8Res.ok) {
      const playlist = await m3u8Res.text();
      streams = parseMasterPlaylist(playlist, masterUrl);
    }
  } catch {
    // نكتفي بـ masterUrl لو تعذر قراءة الـ variants
  }

  return { embedUrl, masterUrl, streams };
}

// تحليل #EXT-X-STREAM-INF واستخراج الجودات كما طلبت
function parseMasterPlaylist(content, baseUrl) {
  const lines = content.split(/\r?\n/);
  const variants = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line.startsWith('#EXT-X-STREAM-INF:')) continue;

    const attrs = line.slice('#EXT-X-STREAM-INF:'.length);
    const programIdMatch = attrs.match(/PROGRAM-ID=([^,]+)/i);
    const bwMatch = attrs.match(/BANDWIDTH=(\d+)/i);
    const resMatch = attrs.match(/RESOLUTION=([^\s,]+)/i);
    const fpsMatch = attrs.match(/FRAME-RATE=([^\s,]+)/i);
    const codecsMatch = attrs.match(/CODECS="([^"]+)"/i);

    let uri = '';
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j].trim();
      if (!next) continue;
      if (!next.startsWith('#')) {
        uri = new URL(next, baseUrl).toString();
        i = j;
      }
      break;
    }

    if (uri) {
      variants.push({
        programId: programIdMatch ? programIdMatch[1] : null,
        bandwidth: bwMatch ? Number(bwMatch[1]) : null,
        resolution: resMatch ? resMatch[1] : null,
        frameRate: fpsMatch ? Number(fpsMatch[1]) : null,
        codecs: codecsMatch ? codecsMatch[1] : null,
        url: uri
      });
    }
  }

  return variants;
}

// 1) المواد
app.get('/api/nav/subjects', async (req, res) => {
  try {
    const refresh = req.query.refresh === '1';
    const raw = await cachedGet('subjects', '/api/nav/subjects', refresh);
    const subjects = Array.isArray(raw?.subjects)
      ? raw.subjects.map((s) => ({ ...s, imageUrl: resolveUrl(s.image) }))
      : [];
    res.json({ ...raw, subjects });
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 2) المدرسون
app.get('/api/nav/teachers', async (req, res) => {
  try {
    const subject = String(req.query.subject || '').trim();
    if (!subject) return res.status(400).json({ ok: false, error: 'subject مطلوب' });

    const refresh = req.query.refresh === '1';
    const raw = await cachedGet(
      `teachers:${subject}`,
      `/api/nav/teachers?subject=${encodeURIComponent(subject)}`,
      refresh
    );
    const teachers = Array.isArray(raw?.teachers)
      ? raw.teachers.map((t) => ({ ...t, imageUrl: resolveUrl(t.image) }))
      : [];
    res.json({ ...raw, teachers });
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 3) الفصول
app.get('/api/nav/chapters', async (req, res) => {
  try {
    const subject = String(req.query.subject || '').trim();
    const teacher = String(req.query.teacher || '').trim();
    if (!subject || !teacher) {
      return res.status(400).json({ ok: false, error: 'subject و teacher مطلوبان' });
    }

    const refresh = req.query.refresh === '1';
    const raw = await cachedGet(
      `chapters:${subject}:${teacher}`,
      `/api/nav/chapters?subject=${encodeURIComponent(subject)}&teacher=${encodeURIComponent(teacher)}`,
      refresh
    );
    const groups = Array.isArray(raw?.groups)
      ? raw.groups.map((g) => ({
          ...g,
          imageUrl: resolveUrl(g.image),
          chapters: Array.isArray(g.chapters)
            ? g.chapters.map((c) => ({
                ...c,
                imageUrl: resolveUrl(c.image),
                subjectImageUrl: resolveUrl(c.subject_image)
              }))
            : []
        }))
      : [];
    res.json({ ...raw, groups });
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 4) المحاضرات
app.get('/api/nav/lessons', async (req, res) => {
  try {
    const chapter = String(req.query.chapter || '').trim();
    if (!chapter) return res.status(400).json({ ok: false, error: 'chapter مطلوب' });

    const refresh = req.query.refresh === '1';
    const raw = await cachedGet(
      `lessons:${chapter}`,
      `/api/nav/lessons?chapter=${encodeURIComponent(chapter)}`,
      refresh
    );
    const lessons = Array.isArray(raw?.lessons)
      ? raw.lessons.map((l) => ({
          ...l,
          chapterImageUrl: resolveUrl(l.ci),
          subjectImageUrl: resolveUrl(l.si)
        }))
      : [];
    res.json({ ...raw, lessons });
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 5) تفاصيل المحاضرة
app.get('/api/lesson', async (req, res) => {
  try {
    const id = String(req.query.id || '').trim();
    if (!id) return res.status(400).json({ ok: false, error: 'id مطلوب' });

    const refresh = req.query.refresh === '1';
    const data = await cachedGet(`lesson:${id}`, `/api/lesson?id=${encodeURIComponent(id)}`, refresh);
    res.json(data);
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 6) فك التوكن عبر /api/resolve/:token
app.get('/api/resolve/:token', async (req, res) => {
  try {
    const token = String(req.params.token || '').trim();
    if (!token) return res.status(400).json({ ok: false, error: 'token مطلوب' });

    const refresh = req.query.refresh === '1';
    const data = await cachedGet(
      `resolve:${token}`,
      `/api/resolve/${encodeURIComponent(token)}`,
      refresh,
      PLAY_TTL_MS
    );
    res.json(data);
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 7) POST /api/play -> يرجع token + resolve + (اختيارياً) masterUrl و streams للمشغل الخاص
app.post('/api/play', async (req, res) => {
  try {
    const lesson_id = String(req.body?.lesson_id || '').trim();
    const part = Number(req.body?.part);
    const extractHls = req.body?.extract !== false; // افتراضياً يحاول استخراج m3u8 والجودات
    const refresh = req.body?.refresh === true;

    if (!lesson_id || !Number.isFinite(part) || part < 1) {
      return res.status(400).json({ ok: false, error: 'lesson_id و part صحيح مطلوبان' });
    }

    const cacheKey = `play:${lesson_id}:${part}:${extractHls ? 'hls' : 'raw'}`;
    const now = Date.now();
    const hit = cache.get(cacheKey);
    if (!refresh && hit && hit.expiresAt > now) {
      return res.json(hit.data);
    }

    const playData = await drosakFetch('/api/play', {
      method: 'POST',
      body: JSON.stringify({ lesson_id, part })
    });

    let resolvedUrl = playData?.url || '';
    if (!resolvedUrl && playData?.token) {
      const resolved = await cachedGet(
        `resolve:${playData.token}`,
        `/api/resolve/${encodeURIComponent(playData.token)}`,
        refresh,
        PLAY_TTL_MS
      );
      resolvedUrl = resolved?.url || '';
    }

    let hls = { masterUrl: null, streams: [] };
    if (extractHls && resolvedUrl) {
      try {
        hls = await extractMasterM3u8FromEmbed(resolvedUrl);
      } catch {
        // نرجع embedUrl حتى لو فشل الاستخراج المباشر
      }
    }

    const payload = {
      ok: true,
      lesson_id,
      part: playData?.part ?? part,
      kind: playData?.kind || 'embed',
      token: playData?.token || null,
      url: resolvedUrl,
      masterUrl: hls.masterUrl,
      streams: hls.streams,
      proxyMasterUrl: hls.masterUrl
        ? `/api/hls-proxy?url=${encodeURIComponent(hls.masterUrl)}`
        : null
    };

    cache.set(cacheKey, { expiresAt: now + PLAY_TTL_MS, data: payload });
    res.json(payload);
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 8) HLS Proxy لإعادة كتابة روابط m3u8 وتمرير المقاطع مع Referer/Origin المطلوبين
app.get('/api/hls-proxy', async (req, res) => {
  try {
    const rawUrl = String(req.query.url || '').trim();
    if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) {
      return res.status(400).json({ ok: false, error: 'url غير صالح' });
    }

    const targetUrl = new URL(rawUrl);
    const upstream = await fetch(targetUrl.toString(), {
      headers: {
        'user-agent': BASE_HEADERS['user-agent'],
        origin: BASE_ORIGIN,
        referer: 'https://vidmoly.biz/'
      }
    });

    if (!upstream.ok) {
      return res.status(upstream.status).end();
    }

    const contentType = upstream.headers.get('content-type') || '';
    const isPlaylist =
      targetUrl.pathname.endsWith('.m3u8') ||
      contentType.includes('mpegurl') ||
      contentType.includes('x-mpegURL');

    if (isPlaylist) {
      const text = await upstream.text();
      const rewritten = text
        .split(/\r?\n/)
        .map((line) => {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('#')) return line;
          const abs = new URL(trimmed, targetUrl.toString()).toString();
          return `/api/hls-proxy?url=${encodeURIComponent(abs)}`;
        })
        .join('\n');

      res.setHeader('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      return res.send(rewritten);
    }

    if (contentType) res.setHeader('Content-Type', contentType);
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.send(buf);
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

app.get('/', (req, res) => {
  res.json({
    ok: true,
    upstream: BASE_ORIGIN,
    endpoints: [
      'GET /api/nav/subjects',
      'GET /api/nav/teachers?subject=...',
      'GET /api/nav/chapters?subject=...&teacher=...',
      'GET /api/nav/lessons?chapter=...',
      'GET /api/lesson?id=...',
      'GET /api/resolve/:token',
      'POST /api/play',
      'GET /api/hls-proxy?url=...'
    ]
  });
});

http.createServer(app).listen(PORT, () => {
  console.log(`Drosak App API + HLS Proxy running on port ${PORT}`);
});
