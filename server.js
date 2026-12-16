const express = require('express');
const http = require('node:http');

const app = express();
const PORT = process.env.PORT || 3000;

const BASE_ORIGIN = 'https://drosak.pages.dev';
const CATALOG_URL = `${BASE_ORIGIN}/api/catalog`;
const LESSON_URL = `${BASE_ORIGIN}/api/lesson`;
const COOKIE_DK = process.env.DROSAK_COOKIE || 'dk=bfb35442e1524170b26801b5fe492ff5d4b04d0b18f447f9a452d1d77cd1dce6';

const DROSAK_HEADERS = {
  'pragma': 'no-cache',
  'cache-control': 'no-cache',
  'sec-ch-ua-platform': '"Android"',
  'user-agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36',
  'sec-ch-ua': '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
  'sec-ch-ua-mobile': '?1',
  'accept': '*/*',
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'cors',
  'sec-fetch-dest': 'empty',
  'referer': `${BASE_ORIGIN}/`,
  'accept-language': 'ar-EG,ar;q=0.9,en-EG;q=0.8,en-US;q=0.7,en;q=0.6',
  'cookie': COOKIE_DK
};

const cache = {
  catalog: null,
  catalogFetchedAt: 0,
  lessons: new Map() // id -> { data, fetchedAt }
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

      const totalLessonsInChapters = structuredChapters.reduce((acc, c) => acc + c.lessonCount, 0);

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
  res.send(`<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>دروسك - مستكشف المواد والفيديوهات</title>
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface-2: #162033;
      --border: rgba(148, 163, 184, 0.16);
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #22c55e;
      --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
      background: radial-gradient(circle at top right, #132238 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
    }
    .container {
      max-width: 1240px;
      margin: 0 auto;
      padding: 20px 16px 60px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      background: rgba(15, 23, 42, 0.85);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 16px 20px;
      backdrop-filter: blur(12px);
      margin-bottom: 18px;
    }
    .brand h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 800;
      letter-spacing: -0.2px;
    }
    .brand p {
      margin: 4px 0 0;
      font-size: 12px;
      color: var(--muted);
    }
    .header-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
    }
    .search-box {
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 12px;
      padding: 10px 14px;
      font-size: 13px;
      min-width: 240px;
      outline: none;
    }
    .search-box:focus {
      border-color: var(--accent);
    }
    .btn {
      background: linear-gradient(135deg, #0284c7, #4f46e5);
      color: #fff;
      border: none;
      border-radius: 12px;
      padding: 10px 14px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
    }
    .btn.secondary {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    .stats-bar {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 10px;
      margin-bottom: 18px;
    }
    .stat-box {
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid var(--border);
      border-radius: 15px;
      padding: 12px 14px;
      text-align: center;
    }
    .stat-box .val {
      font-size: 19px;
      font-weight: 800;
      color: var(--accent);
    }
    .stat-box .lbl {
      font-size: 11px;
      color: var(--muted);
      margin-top: 2px;
    }

    .breadcrumb {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-bottom: 18px;
      font-size: 13px;
    }
    .crumb {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 7px 12px;
      border-radius: 999px;
      cursor: pointer;
      font-weight: 600;
    }
    .crumb.active {
      background: rgba(56, 189, 248, 0.16);
      border-color: rgba(56, 189, 248, 0.45);
      color: #7dd3fc;
      cursor: default;
    }
    .sep { color: var(--muted); }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
      gap: 14px;
    }
    .card {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid var(--border);
      border-radius: 18px;
      overflow: hidden;
      cursor: pointer;
      transition: transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease;
      display: flex;
      flex-direction: column;
    }
    .card:hover {
      transform: translateY(-3px);
      border-color: rgba(56, 189, 248, 0.45);
      box-shadow: 0 14px 30px rgba(0, 0, 0, 0.4);
    }
    .card-cover {
      height: 128px;
      background: var(--surface-2);
      position: relative;
      overflow: hidden;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .card-cover img {
      width: 100%;
      height: 100%;
      object-fit: cover;
    }
    .avatar-wrap {
      height: 140px;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.14), rgba(129, 140, 248, 0.14));
      display: flex;
      align-items: center;
      justify-content: center;
      padding-top: 8px;
    }
    .avatar-wrap img {
      width: 92px;
      height: 92px;
      border-radius: 50%;
      object-fit: cover;
      border: 3px solid rgba(255, 255, 255, 0.18);
      background: var(--surface);
    }
    .tag-pill {
      position: absolute;
      top: 10px;
      left: 10px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 800;
      color: #090d16;
      background: var(--accent);
    }
    .card-body {
      padding: 14px;
      flex: 1;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 10px;
    }
    .card-title {
      font-size: 15px;
      font-weight: 800;
      margin: 0;
      line-height: 1.4;
    }
    .card-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      font-size: 11px;
      color: var(--muted);
    }
    .badge {
      background: var(--surface-2);
      border: 1px solid var(--border);
      padding: 3px 8px;
      border-radius: 8px;
      color: #cbd5e1;
    }

    .lessons-list {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 10px;
    }
    .lesson-item {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 12px 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      cursor: pointer;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .lesson-item:hover {
      border-color: var(--accent);
      background: var(--surface-2);
    }
    .lesson-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .lesson-num {
      width: 30px;
      height: 30px;
      border-radius: 10px;
      background: rgba(56, 189, 248, 0.15);
      color: var(--accent);
      font-weight: 800;
      font-size: 13px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .lesson-id {
      font-size: 11px;
      color: var(--muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    /* Drawer / Modal */
    .drawer-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(2, 6, 23, 0.78);
      backdrop-filter: blur(6px);
      z-index: 1000;
      display: none;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .drawer-backdrop.open {
      display: flex;
    }
    .drawer {
      width: 100%;
      max-width: 820px;
      max-height: 88vh;
      overflow-y: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 22px;
      padding: 20px;
      box-shadow: 0 30px 70px rgba(0, 0, 0, 0.65);
    }
    .drawer-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 16px;
    }
    .drawer-top h2 {
      margin: 0;
      font-size: 17px;
      font-weight: 800;
    }
    .close-btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 7px 12px;
      cursor: pointer;
      font-weight: 700;
    }
    .sec-title {
      font-size: 14px;
      font-weight: 800;
      margin: 16px 0 10px;
      color: #7dd3fc;
    }
    .media-card {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .media-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 8px;
    }
    .media-title {
      font-size: 13px;
      font-weight: 700;
      line-height: 1.4;
    }
    .media-actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .mini-btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 5px 10px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      text-decoration: none;
    }
    .mini-btn.primary {
      background: #0284c7;
      border-color: #0284c7;
      color: #fff;
    }
    .player-frame {
      width: 100%;
      aspect-ratio: 16 / 9;
      border: 0;
      border-radius: 12px;
      background: #000;
      margin-top: 8px;
    }
    .empty-msg, .loading-msg, .err-msg {
      text-align: center;
      padding: 30px 16px;
      border-radius: 16px;
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .err-msg {
      color: #fca5a5;
      border-color: rgba(239, 68, 68, 0.35);
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>مستكشف دروسك</h1>
        <p>مواد • مدرسين • فصول • محاضرات • فيديوهات وملفات</p>
      </div>
      <div class="header-actions">
        <input type="search" id="searchInput" class="search-box" placeholder="ابحث عن مادة، مدرس، فصل، أو محاضرة..." />
        <button id="refreshBtn" class="btn secondary">تحديث البيانات</button>
      </div>
    </header>

    <div class="stats-bar" id="statsBar"></div>
    <div class="breadcrumb" id="breadcrumb"></div>
    <div id="contentArea"><div class="loading-msg">جاري تحميل الكتالوج...</div></div>
  </div>

  <div class="drawer-backdrop" id="lessonModal">
    <div class="drawer">
      <div class="drawer-top">
        <h2 id="modalTitle">تفاصيل المحاضرة</h2>
        <button class="close-btn" id="closeModal">إغلاق ✕</button>
      </div>
      <div id="modalBody"><div class="loading-msg">جاري جلب الفيديوهات والملفات...</div></div>
    </div>
  </div>

  <script>
    const state = {
      catalog: null,
      selectedSubject: null,
      selectedTeacher: null,
      selectedChapter: null,
      searchQuery: ''
    };

    const statsBar = document.getElementById('statsBar');
    const breadcrumbEl = document.getElementById('breadcrumb');
    const contentArea = document.getElementById('contentArea');
    const searchInput = document.getElementById('searchInput');
    const refreshBtn = document.getElementById('refreshBtn');
    const lessonModal = document.getElementById('lessonModal');
    const modalTitle = document.getElementById('modalTitle');
    const modalBody = document.getElementById('modalBody');
    const closeModal = document.getElementById('closeModal');

    function renderStats(stats = {}) {
      const items = [
        { label: 'المواد', val: stats.subjects ?? state.catalog?.subjects?.length ?? 0 },
        { label: 'المدرسين', val: stats.teachers ?? '-' },
        { label: 'الفصول', val: stats.chapters ?? '-' },
        { label: 'المحاضرات', val: stats.lessons ?? '-' },
        { label: 'الفيديوهات', val: stats.videos ?? '-' },
        { label: 'الملفات', val: stats.files ?? '-' }
      ];
      statsBar.innerHTML = items.map(it => \`
        <div class="stat-box">
          <div class="val">\${it.val}</div>
          <div class="lbl">\${it.label}</div>
        </div>
      \`).join('');
    }

    function renderBreadcrumb() {
      const parts = [];
      parts.push({
        label: 'كل المواد',
        active: !state.selectedSubject,
        onClick: () => {
          state.selectedSubject = null;
          state.selectedTeacher = null;
          state.selectedChapter = null;
          render();
        }
      });

      if (state.selectedSubject) {
        parts.push({
          label: state.selectedSubject.name,
          active: !state.selectedTeacher,
          onClick: () => {
            state.selectedTeacher = null;
            state.selectedChapter = null;
            render();
          }
        });
      }

      if (state.selectedTeacher) {
        parts.push({
          label: state.selectedTeacher.name,
          active: !state.selectedChapter,
          onClick: () => {
            state.selectedChapter = null;
            render();
          }
        });
      }

      if (state.selectedChapter) {
        parts.push({
          label: state.selectedChapter.name,
          active: true,
          onClick: null
        });
      }

      breadcrumbEl.innerHTML = parts.map((p, i) => {
        const sep = i > 0 ? '<span class="sep">/</span>' : '';
        return \`\${sep}<button class="crumb \${p.active ? 'active' : ''}" data-idx="\${i}">\${p.label}</button>\`;
      }).join('');

      breadcrumbEl.querySelectorAll('.crumb:not(.active)').forEach(btn => {
        const idx = Number(btn.dataset.idx);
        btn.addEventListener('click', () => parts[idx]?.onClick?.());
      });
    }

    function matchesSearch(text) {
      const q = state.searchQuery.trim().toLowerCase();
      if (!q) return true;
      return String(text || '').toLowerCase().includes(q);
    }

    function renderSubjects() {
      const list = (state.catalog?.subjects || []).filter(s =>
        matchesSearch(s.name) || matchesSearch(s.tag) || s.teachers.some(t => matchesSearch(t.name))
      );

      if (!list.length) {
        contentArea.innerHTML = '<div class="empty-msg">لا توجد مواد مطابقة للبحث</div>';
        return;
      }

      contentArea.innerHTML = \`<div class="grid">\${list.map((s, idx) => \`
        <div class="card" data-sidx="\${idx}">
          <div class="card-cover" style="background:\${s.color}22">
            \${s.cover ? \`<img src="\${s.cover}" alt="\${s.name}" loading="lazy" onerror="this.style.display='none'" />\` : ''}
            \${s.tag ? \`<span class="tag-pill" style="background:\${s.color}">\${s.tag}</span>\` : ''}
          </div>
          <div class="card-body">
            <h3 class="card-title">\${s.name}</h3>
            <div class="card-meta">
              <span class="badge">مدرسين: \${s.teacherCount}</span>
              <span class="badge">فصول: \${s.chapterCount}</span>
              <span class="badge">محاضرات: \${s.count}</span>
              <span class="badge">فيديوهات: \${s.videoCount}</span>
            </div>
          </div>
        </div>
      \`).join('')}</div>\`;

      contentArea.querySelectorAll('.card').forEach(card => {
        card.addEventListener('click', () => {
          const subj = list[Number(card.dataset.sidx)];
          state.selectedSubject = subj;
          state.selectedTeacher = null;
          state.selectedChapter = null;
          render();
        });
      });
    }

    function renderTeachers() {
      const subj = state.selectedSubject;
      const list = (subj.teachers || []).filter(t =>
        matchesSearch(t.name) || t.chapters.some(c => matchesSearch(c.name))
      );

      if (!list.length) {
        contentArea.innerHTML = '<div class="empty-msg">لا يوجد مدرسين مطابقين للبحث</div>';
        return;
      }

      contentArea.innerHTML = \`<div class="grid">\${list.map((t, idx) => \`
        <div class="card" data-tidx="\${idx}">
          <div class="avatar-wrap">
            \${t.photo ? \`<img src="\${t.photo}" alt="\${t.name}" loading="lazy" onerror="this.style.display='none'" />\` : ''}
          </div>
          <div class="card-body">
            <h3 class="card-title">\${t.name}</h3>
            <div class="card-meta">
              <span class="badge">فصول: \${t.chapterCount}</span>
              <span class="badge">محاضرات: \${t.count}</span>
              <span class="badge">فيديوهات: \${t.videoCount}</span>
            </div>
          </div>
        </div>
      \`).join('')}</div>\`;

      contentArea.querySelectorAll('.card').forEach(card => {
        card.addEventListener('click', () => {
          state.selectedTeacher = list[Number(card.dataset.tidx)];
          state.selectedChapter = null;
          render();
        });
      });
    }

    function renderChapters() {
      const teacher = state.selectedTeacher;
      const list = (teacher.chapters || []).filter(c =>
        matchesSearch(c.name) || c.lessons.some(l => matchesSearch(l.id) || matchesSearch(l.title))
      );

      if (!list.length) {
        contentArea.innerHTML = '<div class="empty-msg">لا توجد فصول مطابقة للبحث</div>';
        return;
      }

      contentArea.innerHTML = \`<div class="grid">\${list.map((c, idx) => \`
        <div class="card" data-cidx="\${idx}">
          <div class="card-cover">
            \${c.thumb ? \`<img src="\${c.thumb}" alt="\${c.name}" loading="lazy" onerror="this.style.display='none'" />\` : ''}
          </div>
          <div class="card-body">
            <h3 class="card-title">\${c.name}</h3>
            <div class="card-meta">
              <span class="badge">محاضرات: \${c.lessonCount}</span>
            </div>
          </div>
        </div>
      \`).join('')}</div>\`;

      contentArea.querySelectorAll('.card').forEach(card => {
        card.addEventListener('click', () => {
          state.selectedChapter = list[Number(card.dataset.cidx)];
          render();
        });
      });
    }

    function renderLessons() {
      const ch = state.selectedChapter;
      const list = (ch.lessons || []).filter(l =>
        matchesSearch(l.title) || matchesSearch(l.id)
      );

      if (!list.length) {
        contentArea.innerHTML = '<div class="empty-msg">لا توجد محاضرات مطابقة للبحث</div>';
        return;
      }

      contentArea.innerHTML = \`<div class="lessons-list">\${list.map(l => \`
        <div class="lesson-item" data-lid="\${l.id}" data-ltitle="\${l.title}">
          <div class="lesson-left">
            <span class="lesson-num">\${l.index}</span>
            <div style="min-width:0">
              <div class="card-title">\${l.title}</div>
              <div class="lesson-id">\${l.id}</div>
            </div>
          </div>
          <span class="badge">فتح ←</span>
        </div>
      \`).join('')}</div>\`;

      contentArea.querySelectorAll('.lesson-item').forEach(item => {
        item.addEventListener('click', () => {
          openLesson(item.dataset.lid, item.dataset.ltitle);
        });
      });
    }

    async function openLesson(lessonId, title) {
      modalTitle.textContent = \`\${title} (\${lessonId})\`;
      modalBody.innerHTML = '<div class="loading-msg">جاري جلب الفيديوهات والملفات من السيرفر...</div>';
      lessonModal.classList.add('open');

      try {
        const res = await fetch(\`/api/lesson?id=\${encodeURIComponent(lessonId)}\`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'تعذر تحميل المحاضرة');

        const videosHtml = data.videos.length
          ? data.videos.map((v, idx) => \`
              <div class="media-card">
                <div class="media-header">
                  <div class="media-title">\${v.index}. \${v.label}</div>
                  <div class="media-actions">
                    <button class="mini-btn primary" data-embed="\${v.url}" data-pidx="\${idx}">تشغيل هنا</button>
                    <button class="mini-btn" data-copy="\${v.url}">نسخ الرابط</button>
                    <a class="mini-btn" href="\${v.url}" target="_blank" rel="noopener">فتح خارجي ↗</a>
                  </div>
                </div>
                <div id="player-slot-\${idx}"></div>
              </div>
            \`).join('')
          : '<div class="empty-msg">لا توجد فيديوهات مسجلة لهذه المحاضرة</div>';

        const filesHtml = data.files.length
          ? data.files.map(f => \`
              <div class="media-card">
                <div class="media-header">
                  <div class="media-title">\${f.name} <span class="badge">\${f.type}</span></div>
                  <div class="media-actions">
                    <a class="mini-btn primary" href="\${f.url}" target="_blank" rel="noopener">فتح / تحميل الملف ↗</a>
                    <button class="mini-btn" data-copy="\${f.url}">نسخ الرابط</button>
                  </div>
                </div>
              </div>
            \`).join('')
          : '<div class="empty-msg">لا توجد ملفات مرفقة</div>';

        const examsHtml = data.exams.length
          ? data.exams.map(e => \`
              <div class="media-card">
                <div class="media-header">
                  <div class="media-title">\${e.name}</div>
                  <div class="media-actions">
                    <span class="badge">الأسئلة: \${e.questions}</span>
                    <span class="badge">المدة: \${e.timeMinutes} د</span>
                    <span class="badge">المحاولات: \${e.attempts}</span>
                  </div>
                </div>
              </div>
            \`).join('')
          : '<div class="empty-msg">لا توجد اختبارات مرفقة</div>';

        modalBody.innerHTML = \`
          <div class="sec-title">الفيديوهات (\${data.videos.length})</div>
          \${videosHtml}
          <div class="sec-title">الملفات والـ PDF (\${data.files.length})</div>
          \${filesHtml}
          <div class="sec-title">الاختبارات (\${data.exams.length})</div>
          \${examsHtml}
        \`;

        modalBody.querySelectorAll('[data-embed]').forEach(btn => {
          btn.addEventListener('click', () => {
            const slot = document.getElementById(\`player-slot-\${btn.dataset.pidx}\`);
            if (!slot) return;
            slot.innerHTML = \`<iframe class="player-frame" src="\${btn.dataset.embed}" allowfullscreen allow="autoplay; encrypted-media"></iframe>\`;
          });
        });

        modalBody.querySelectorAll('[data-copy]').forEach(btn => {
          btn.addEventListener('click', async () => {
            try {
              await navigator.clipboard.writeText(btn.dataset.copy);
              const old = btn.textContent;
              btn.textContent = 'تم النسخ ✓';
              setTimeout(() => { btn.textContent = old; }, 1200);
            } catch (_) {}
          });
        });
      } catch (err) {
        modalBody.innerHTML = \`<div class="err-msg">\${err.message}</div>\`;
      }
    }

    function render() {
      renderStats(state.catalog?.stats);
      renderBreadcrumb();

      if (!state.catalog) {
        contentArea.innerHTML = '<div class="loading-msg">جاري تحميل الكتالوج...</div>';
        return;
      }

      if (state.selectedChapter) return renderLessons();
      if (state.selectedTeacher) return renderChapters();
      if (state.selectedSubject) return renderTeachers();
      return renderSubjects();
    }

    async function loadCatalog(refresh = false) {
      refreshBtn.disabled = true;
      contentArea.innerHTML = '<div class="loading-msg">جاري جلب البيانات من المصدر...</div>';
      try {
        const res = await fetch(\`/api/catalog\${refresh ? '?refresh=1' : ''}\`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'فشل تحميل الكتالوج');
        state.catalog = data;
        state.selectedSubject = null;
        state.selectedTeacher = null;
        state.selectedChapter = null;
        render();
      } catch (err) {
        contentArea.innerHTML = \`<div class="err-msg">\${err.message}</div>\`;
      } finally {
        refreshBtn.disabled = false;
      }
    }

    searchInput.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      render();
    });

    refreshBtn.addEventListener('click', () => loadCatalog(true));
    closeModal.addEventListener('click', () => lessonModal.classList.remove('open'));
    lessonModal.addEventListener('click', (e) => {
      if (e.target === lessonModal) lessonModal.classList.remove('open');
    });

    loadCatalog(false);
  </script>
</body>
</html>`);
});

http.createServer(app).listen(PORT, () => {
  console.log(`Drosak explorer running on port ${PORT}`);
});
