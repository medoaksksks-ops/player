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

const cache = new Map(); // key -> { expiresAt, data }
const TTL_MS = 5 * 60 * 1000;

function resolveUrl(pathOrUrl) {
  if (!pathOrUrl) return '';
  if (/^https?:\/\//i.test(pathOrUrl)) return pathOrUrl;
  return `${BASE_ORIGIN}/${String(pathOrUrl).replace(/^\/+/, '')}`;
}

async function drosakFetch(pathWithQuery, options = {}) {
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

  if (!res.ok) {
    throw new Error(json?.error || `فشل الطلب من المصدر (HTTP ${res.status})`);
  }

  return json;
}

async function cachedGet(cacheKey, pathWithQuery, forceRefresh = false) {
  const now = Date.now();
  const hit = cache.get(cacheKey);
  if (!forceRefresh && hit && hit.expiresAt > now) {
    return hit.data;
  }

  const data = await drosakFetch(pathWithQuery, { method: 'GET' });
  cache.set(cacheKey, { expiresAt: now + TTL_MS, data });
  return data;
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

// 2) المدرسون حسب المادة
app.get('/api/nav/teachers', async (req, res) => {
  try {
    const subject = String(req.query.subject || '').trim();
    if (!subject) {
      return res.status(400).json({ ok: false, error: 'subject مطلوب' });
    }
    const refresh = req.query.refresh === '1';
    const qs = `?subject=${encodeURIComponent(subject)}`;
    const raw = await cachedGet(`teachers:${subject}`, `/api/nav/teachers${qs}`, refresh);
    const teachers = Array.isArray(raw?.teachers)
      ? raw.teachers.map((t) => ({ ...t, imageUrl: resolveUrl(t.image) }))
      : [];

    res.json({ ...raw, teachers });
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 3) الفصول حسب المادة والمدرس
app.get('/api/nav/chapters', async (req, res) => {
  try {
    const subject = String(req.query.subject || '').trim();
    const teacher = String(req.query.teacher || '').trim();
    if (!subject || !teacher) {
      return res.status(400).json({ ok: false, error: 'subject و teacher مطلوبان' });
    }
    const refresh = req.query.refresh === '1';
    const qs = `?subject=${encodeURIComponent(subject)}&teacher=${encodeURIComponent(teacher)}`;
    const raw = await cachedGet(`chapters:${subject}:${teacher}`, `/api/nav/chapters${qs}`, refresh);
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

// 4) المحاضرات حسب الفصل
app.get('/api/nav/lessons', async (req, res) => {
  try {
    const chapter = String(req.query.chapter || '').trim();
    if (!chapter) {
      return res.status(400).json({ ok: false, error: 'chapter مطلوب' });
    }
    const refresh = req.query.refresh === '1';
    const qs = `?chapter=${encodeURIComponent(chapter)}`;
    const raw = await cachedGet(`lessons:${chapter}`, `/api/nav/lessons${qs}`, refresh);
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
    if (!id) {
      return res.status(400).json({ ok: false, error: 'id مطلوب' });
    }
    const refresh = req.query.refresh === '1';
    const qs = `?id=${encodeURIComponent(id)}`;
    const data = await cachedGet(`lesson:${id}`, `/api/lesson${qs}`, refresh);
    res.json(data);
  } catch (err) {
    res.status(502).json({ ok: false, error: err.message });
  }
});

// 6) جلب رابط تشغيل جزء محدد من المحاضرة
app.post('/api/play', async (req, res) => {
  try {
    const lesson_id = String(req.body?.lesson_id || '').trim();
    const part = Number(req.body?.part);
    if (!lesson_id || !Number.isFinite(part) || part < 1) {
      return res.status(400).json({ ok: false, error: 'lesson_id و part صحيح مطلوبان' });
    }

    const data = await drosakFetch('/api/play', {
      method: 'POST',
      body: JSON.stringify({ lesson_id, part })
    });
    res.json(data);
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
      'POST /api/play'
    ]
  });
});

http.createServer(app).listen(PORT, () => {
  console.log(`Drosak App API running on port ${PORT}`);
});
