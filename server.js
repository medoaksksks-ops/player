const express = require('express');
const http = require('node:http');

const app = express();
const PORT = process.env.PORT || 3000;

const BASE_ORIGIN = 'https://drosak.pages.dev';
const CATALOG_URL = `${BASE_ORIGIN}/api/catalog`;
const LESSON_URL = `${BASE_ORIGIN}/api/lesson`;
const COOKIE_DK =
  process.env.DROSAK_COOKIE ||
  'dk=bfb35442e1524170b26801b5fe492ff5d4b04d0b18f447f9a452d1d77cd1dce6';

const DROSAK_HEADERS = {
  pragma: 'no-cache',
  'cache-control': 'no-cache',
  'sec-ch-ua-platform': '"Android"',
  'user-agent':
    'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36',
  'sec-ch-ua': '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
  'sec-ch-ua-mobile': '?1',
  accept: '*/*',
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'cors',
  'sec-fetch-dest': 'empty',
  referer: `${BASE_ORIGIN}/`,
  'accept-language': 'ar-EG,ar;q=0.9,en-EG;q=0.8,en-US;q=0.7,en;q=0.6',
  cookie: COOKIE_DK
};

// فتح السيرفر لأي موقع أو تطبيق خارجي (CORS مفتوح بالكامل)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With, Accept, Origin');
  res.setHeader('Access-Control-Expose-Headers', '*');
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

app.use(express.json());

const cache = {
  catalog: null,
  catalogFetchedAt: 0,
  lessons: new Map()
};

const CATALOG_TTL_MS = 5 * 60 * 1000;
const LESSON_TTL_MS = 30 * 60 * 1000;

function resolveAssetUrl(relOrAbs) {
  if (!relOrAbs) return '';
  if (/^https?:\/\//i.test(relOrAbs)) return relOrAbs;
  return `${BASE_ORIGIN}/${String(relOrAbs).replace(/^\/+/, '')}`;
}

function normalizeCatalog(raw) {
  const subjects = Array.isArray(raw?.subjects) ? raw.subjects : [];

  const structuredSubjects = subjects.map((subj) => {
    const teachers = Array.isArray(subj.teachers) ? subj.teachers : [];
    const structuredTeachers = teachers.map((t, tIdx) => {
      const chapters = Array.isArray(t.chapters) ? t.chapters : [];
      const structuredChapters = chapters.map((ch, cIdx) => {
        const lessonIds = Array.isArray(ch.lessons) ? ch.lessons : [];
        return {
          id: `${subj.id || 's'}-${tIdx}-${cIdx}`,
          name: ch.name || 'فصل بدون عنوان',
          thumb: resolveAssetUrl(ch.thumb),
          lessonCount: lessonIds.length,
          lessons: lessonIds.map((lid, lIdx) => ({
            id: String(lid),
            index: lIdx + 1,
            title: `محاضرة ${lIdx + 1}`
          }))
        };
      });

      const totalLessonsInChapters = structuredChapters.reduce(
        (acc, c) => acc + c.lessonCount,
        0
      );

      return {
        id: `${subj.id || 's'}-t-${tIdx}`,
        name: t.name || 'مدرس',
        photo: resolveAssetUrl(t.photo),
        count: t.count ?? totalLessonsInChapters,
        videoCount: t.videoCount ?? 0,
        chapterCount: t.chapterCount ?? structuredChapters.length,
        chapters: structuredChapters
      };
    });

    return {
      id: subj.id || '',
      name: subj.name || 'مادة',
      tag: subj.tag || '',
      color: subj.color || '#6366f1',
      cover: resolveAssetUrl(subj.cover),
      count: subj.count ?? 0,
      videoCount: subj.videoCount ?? 0,
      teacherCount: subj.teacherCount ?? structuredTeachers.length,
      chapterCount: subj.chapterCount ?? 0,
      teachers: structuredTeachers
    };
  });

  return {
    generated: raw?.generated || new Date().toISOString().slice(0, 10),
    stats: raw?.stats || {},
    subjects: structuredSubjects
  };
}

async function fetchCatalogData(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cache.catalog && now - cache.catalogFetchedAt < CATALOG_TTL_MS) {
    return cache.catalog;
  }

  const res = await fetch(CATALOG_URL, {
    method: 'GET',
    headers: DROSAK_HEADERS
  });

  if (!res.ok) {
    throw new Error(`فشل جلب الكتالوج (HTTP ${res.status})`);
  }

  const raw = await res.json();
  const normalized = normalizeCatalog(raw);
  cache.catalog = normalized;
  cache.catalogFetchedAt = now;
  return normalized;
}

async function fetchLessonData(lessonId, forceRefresh = false) {
  const cleanId = String(lessonId || '').trim();
  if (!cleanId) {
    throw new Error('معرّف المحاضرة مطلوب');
  }

  const now = Date.now();
  const cached = cache.lessons.get(cleanId);
  if (!forceRefresh && cached && now - cached.fetchedAt < LESSON_TTL_MS) {
    return cached.data;
  }

  const url = `${LESSON_URL}?id=${encodeURIComponent(cleanId)}`;
  const res = await fetch(url, {
    method: 'GET',
    headers: DROSAK_HEADERS
  });

  if (!res.ok) {
    throw new Error(`فشل جلب بيانات المحاضرة (HTTP ${res.status})`);
  }

  const raw = await res.json();
  const normalized = {
    id: cleanId,
    videos: Array.isArray(raw?.p)
      ? raw.p.map((v, idx) => ({
          index: idx + 1,
          provider: v.k || 'player',
          url: v.v || '',
          label: v.label || `فيديو ${idx + 1}`
        }))
      : [],
    files: Array.isArray(raw?.f)
      ? raw.f.map((f, idx) => ({
          index: idx + 1,
          name: f.n || `ملف ${idx + 1}`,
          mime: f.m || 'application/pdf',
          url: f.u || '',
          type: f.t || 'FILE'
        }))
      : [],
    exams: Array.isArray(raw?.e)
      ? raw.e.map((e, idx) => ({
          index: idx + 1,
          name: e.n || `اختبار ${idx + 1}`,
          questions: e.q ?? 0,
          timeMinutes: e.tm ?? 0,
          attempts: e.at ?? 0
        }))
      : []
  };

  cache.lessons.set(cleanId, { data: normalized, fetchedAt: now });
  return normalized;
}

app.get('/api/catalog', async (req, res) => {
  try {
    const refresh = req.query.refresh === '1';
    const data = await fetchCatalogData(refresh);
    res.json(data);
  } catch (err) {
    res.status(502).json({ error: err.message || 'خطأ في الاتصال بالمصدر' });
  }
});

app.get('/api/lesson', async (req, res) => {
  try {
    const id = req.query.id;
    const refresh = req.query.refresh === '1';
    const data = await fetchLessonData(id, refresh);
    res.json(data);
  } catch (err) {
    res.status(502).json({ error: err.message || 'خطأ في جلب المحاضرة' });
  }
});

app.get('/', (req, res) => {
  res.json({
    status: 'ok',
    openAccess: true,
    endpoints: ['/api/catalog', '/api/lesson?id=LESSON_ID']
  });
});

http.createServer(app).listen(PORT, () => {
  console.log(`Open Drosak API running on port ${PORT}`);
});
