'use strict';
/**
 * Loop — production server.
 *
 * Founding policy (user decision, 2026-12-13): Loop never freezes or
 * suspends user accounts the way X does. Moderation is graduated:
 *   report -> warning -> hide the individual post (illegal content only).
 * There is intentionally NO endpoint, column, or code path that disables,
 * bans, or suspends an account.
 */
const path = require('path');
const http = require('http');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { WebSocketServer } = require('ws');
const { pool, migrate } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-production';
const POST_LIMIT = 2000;       // characters per post — the same for everyone since 2026-12-20 (all features are free; there are no paid tiers)
const POST_LIMIT_PAID = 2000;  // legacy name for the same limit, kept for the post validator below

app.disable('x-powered-by');
// The composers upload attachments as base64 JSON (a 50MB video is
// roughly 67MB encoded, plus a 10MB music file at roughly 13MB), so
// creating a post needs a much larger body limit than the rest of the
// API. This parser runs first for POST /api/posts only; body-parser
// marks the request as parsed, so the small global parser below then
// skips those requests.
app.post('/api/posts', express.json({ limit: '96mb' }));
// Track registration carries one media file — audio up to 20MB or a
// video up to 50MB — plus an optional artwork image, base64-encoded
// (~70MB worst case for a video work).
app.post('/api/tracks', express.json({ limit: '96mb' }));
app.use(express.json({ limit: '256kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.static(path.join(__dirname, '..', 'public')));

/* --------------------- Digital Asset Links (for TWA) --------------------- */
// Served for the Google Play / Trusted Web Activity integration. The
// Android signing-certificate fingerprint only exists once the app is
// signed in Play Console, so it is supplied by environment variable:
//   ASSETLINKS_SHA256      e.g. "AB:CD:...:EF" (SHA-256 cert fingerprint)
//   ANDROID_PACKAGE_NAME   defaults to "com.loopsns.app"
// Until the fingerprint is configured this endpoint returns an empty
// array, which is valid and simply means "no app is linked yet".
app.get('/.well-known/assetlinks.json', (_req, res) => {
  const fingerprint = (process.env.ASSETLINKS_SHA256 || '').trim();
  res.type('application/json');
  if (!fingerprint) return res.json([]);
  return res.json([{
    relation: ['delegate_permission/common.handle_all_urls'],
    target: {
      namespace: 'android_app',
      package_name: (process.env.ANDROID_PACKAGE_NAME || 'com.loopsns.app').trim(),
      sha256_cert_fingerprints: [fingerprint],
    },
  }]);
});

/* ---------------------------------- auth --------------------------------- */

function signToken(user) {
  return jwt.sign(
    { uid: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: '30d' }
  );
}

async function authRequired(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'login required' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const { rows } = await pool.query(
      'SELECT id, username, display_name, email, bio, lang, is_official, is_admin, is_celebrity, interests FROM users WHERE id = $1',
      [payload.uid]
    );
    if (!rows[0]) return res.status(401).json({ error: 'account not found' });
    req.user = rows[0];
    next();
  } catch (_e) {
    return res.status(401).json({ error: 'invalid or expired token' });
  }
}

async function authOptional(req, _res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  req.user = null;
  if (token) {
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      const { rows } = await pool.query(
        'SELECT id, username, display_name, email, bio, lang, is_official, is_admin, is_celebrity, interests FROM users WHERE id = $1',
        [payload.uid]
      );
      req.user = rows[0] || null;
    } catch (_e) { /* anonymous is fine */ }
  }
  next();
}

function adminRequired(req, res, next) {
  if (!req.user || !req.user.is_admin) {
    return res.status(403).json({ error: 'admin only' });
  }
  next();
}

// Tiny in-memory rate limiter for auth endpoints.
const authHits = new Map();
function authRateLimit(req, res, next) {
  const key = req.ip + ':' + Math.floor(Date.now() / 60000);
  const count = (authHits.get(key) || 0) + 1;
  authHits.set(key, count);
  if (count > 30) return res.status(429).json({ error: 'too many attempts, try again shortly' });
  next();
}

const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;

/* Interest categories a user can pick at signup / profile edit.
   Business-plaza categories plus a wide range of hobby genres.
   Users may also add up to 3 free-text custom interests. */
const INTEREST_CATEGORIES = [
  '競馬情報', '占い・鑑定', '占い・スピリチュアル', 'ファッション', '美容', 'ギフト',
  '旅行', 'グルメ', 'デジタル商品', 'アフィリエイト', '物販', 'サービス',
  'ビジネス', 'テクノロジー', '音楽', '映画・ドラマ', 'アニメ', 'ゲーム',
  'スポーツ', '野球', 'サッカー', 'アート', '読書', 'ペット', '車',
  '釣り', 'キャンプ', 'その他',
];

function sanitizeInterests(input) {
  if (!Array.isArray(input)) return [];
  const seen = new Set();
  for (const v of input) {
    if (INTEREST_CATEGORIES.includes(v)) seen.add(v);
  }
  return [...seen];
}

/* Free-text custom interests: 1-20 chars each, at most 3, never duplicating
   a preset category (those belong in the preset list). */
function sanitizeCustomInterests(input) {
  if (!Array.isArray(input)) return [];
  const out = [];
  for (const v of input) {
    const s = String(v || '').trim().slice(0, 20);
    if (!s || INTEREST_CATEGORIES.includes(s) || out.includes(s)) continue;
    out.push(s);
    if (out.length >= 3) break;
  }
  return out;
}

function mergeInterests(presets, customs) {
  return [...sanitizeInterests(presets), ...sanitizeCustomInterests(customs)];
}

app.post('/api/auth/register', authRateLimit, async (req, res) => {
  const { username, displayName, email, password, lang, interests, customInterests, accountType } = req.body || {};
  if (!USERNAME_RE.test(username || '')) {
    return res.status(400).json({ error: 'username must be 3-20 chars: letters, numbers, underscore' });
  }
  if (!displayName || String(displayName).length > 50) {
    return res.status(400).json({ error: 'display name required (max 50 chars)' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || '')) {
    return res.status(400).json({ error: 'valid email required' });
  }
  if (!password || String(password).length < 8) {
    return res.status(400).json({ error: 'password must be at least 8 characters' });
  }
  const hash = await bcrypt.hash(String(password), 10);
  try {
    const { rows } = await pool.query(
      `INSERT INTO users (username, display_name, email, password_hash, lang, interests, is_celebrity)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, username, display_name, email, bio, lang, is_official, is_admin, is_celebrity, interests`,
      [username, displayName, email, hash, lang === 'en' ? 'en' : 'ja',
       JSON.stringify(mergeInterests(interests, customInterests)),
       accountType === 'celebrity']
    );
    const user = rows[0];
    res.status(201).json({ token: signToken(user), user });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'username or email already taken' });
    throw e;
  }
});

app.post('/api/auth/login', authRateLimit, async (req, res) => {
  const { identifier, password } = req.body || {};
  if (!identifier || !password) return res.status(400).json({ error: 'identifier and password required' });
  const { rows } = await pool.query(
    'SELECT * FROM users WHERE username = $1 OR email = $1',
    [String(identifier)]
  );
  const user = rows[0];
  if (!user || !(await bcrypt.compare(String(password), user.password_hash))) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const { password_hash, ...safe } = user;
  res.json({ token: signToken(user), user: safe });
});

app.post('/api/auth/logout', (_req, res) => {
  // JWT is stateless; the client discards the token. Kept for API symmetry.
  res.json({ ok: true });
});

app.get('/api/me', authRequired, (req, res) => res.json({ user: req.user }));

app.patch('/api/me', authRequired, async (req, res) => {
  const { displayName, bio, lang, interests, customInterests, accountType } = req.body || {};
  const { rows } = await pool.query(
    `UPDATE users SET
       display_name = COALESCE($1, display_name),
       bio = COALESCE($2, bio),
       lang = COALESCE($3, lang),
       interests = COALESCE($5::jsonb, interests),
       is_celebrity = COALESCE($6, is_celebrity)
     WHERE id = $4
     RETURNING id, username, display_name, email, bio, lang, is_official, is_admin, is_celebrity, interests`,
    [
      displayName ? String(displayName).slice(0, 50) : null,
      bio != null ? String(bio).slice(0, 300) : null,
      lang === 'en' || lang === 'ja' ? lang : null,
      req.user.id,
      // Only touch interests when the client actually sent the field;
      // an empty array is a valid choice ("no interests selected").
      interests !== undefined || customInterests !== undefined
        ? JSON.stringify(mergeInterests(interests, customInterests)) : null,
      accountType !== undefined ? accountType === 'celebrity' : null,
    ]
  );
  res.json({ user: rows[0] });
});

/* Account deletion (Google Play requirement; also linked from
   /account-deletion.html). The user must re-enter their password.
   Deletion is PHYSICAL, not a freeze: the users row is deleted and the
   ON DELETE CASCADE foreign keys remove everything the account owns —
   posts (with their media, likes, reposts, saves, polls and votes),
   registered works (tracks) and their files, the business profile,
   follows both ways, direct-chat messages sent and received, reports
   the user filed and warnings issued to them. Posts by OTHER users
   that attached one of the deleted works keep a music reference whose
   track no longer exists; the timeline already renders those as
   "currently unavailable". Nothing is retained that identifies the
   person: no tombstone row, no anonymised shell account. */
app.delete('/api/me', authRequired, authRateLimit, async (req, res) => {
  const { password } = req.body || {};
  if (!password) return res.status(400).json({ error: 'password required' });
  const { rows } = await pool.query(
    'SELECT password_hash FROM users WHERE id = $1',
    [req.user.id]
  );
  if (!rows[0] || !(await bcrypt.compare(String(password), rows[0].password_hash))) {
    return res.status(401).json({ error: 'invalid password' });
  }
  await pool.query('DELETE FROM users WHERE id = $1', [req.user.id]);
  res.json({ ok: true, deleted: true });
});

/* --------------------------------- posts --------------------------------- */

const POST_SELECT = `
  SELECT p.id, p.body, p.link_url, p.price_text, p.is_pr, p.parent_id,
         p.board, p.hidden, p.created_at, p.publish_at, p.music,
         CASE WHEN p.music IS NULL THEN NULL
              WHEN p.music->>'type' = 'library'
                THEN EXISTS(SELECT 1 FROM tracks tr
                             WHERE tr.id = (p.music->>'trackId')::int AND tr.status = 'active')
              ELSE TRUE END AS music_available,
         (SELECT ou.username FROM tracks tr JOIN users ou ON ou.id = tr.owner_id
           WHERE p.music->>'type' = 'library' AND tr.id = (p.music->>'trackId')::int) AS music_owner_username,
         (SELECT ou.is_celebrity FROM tracks tr JOIN users ou ON ou.id = tr.owner_id
           WHERE p.music->>'type' = 'library' AND tr.id = (p.music->>'trackId')::int) AS music_owner_celebrity,
         u.id AS author_id, u.username, u.display_name, u.is_official, u.is_celebrity,
         (SELECT COUNT(*) FROM likes   WHERE post_id = p.id)::int AS like_count,
         (SELECT COUNT(*) FROM reposts WHERE post_id = p.id)::int AS repost_count,
         (SELECT COUNT(*) FROM saves   WHERE post_id = p.id)::int AS save_count,
         (SELECT COUNT(*) FROM posts r WHERE r.parent_id = p.id AND NOT r.hidden)::int AS reply_count,
         EXISTS(SELECT 1 FROM likes   WHERE post_id = p.id AND user_id = $ME)::bool AS liked,
         EXISTS(SELECT 1 FROM reposts WHERE post_id = p.id AND user_id = $ME)::bool AS reposted,
         EXISTS(SELECT 1 FROM saves   WHERE post_id = p.id AND user_id = $ME)::bool AS saved,
         (SELECT COALESCE(json_agg(json_build_object('id', m.id, 'mime', m.mime, 'kind', m.kind) ORDER BY m.id), '[]'::json)
            FROM media m WHERE m.post_id = p.id) AS media,
         (SELECT json_build_object(
            'id', pl.id,
            'options', pl.options,
            'counts', COALESCE((SELECT json_agg(s.cnt ORDER BY s.idx) FROM (
                SELECT (t.ord - 1) AS idx,
                       (SELECT COUNT(*)::int FROM poll_votes v
                         WHERE v.poll_id = pl.id AND v.option_index = (t.ord - 1)) AS cnt
                FROM jsonb_array_elements_text(pl.options) WITH ORDINALITY AS t(val, ord)
              ) s), '[]'::json),
            'total', (SELECT COUNT(*)::int FROM poll_votes v WHERE v.poll_id = pl.id),
            'my_vote', (SELECT v.option_index FROM poll_votes v
                         WHERE v.poll_id = pl.id AND v.user_id = $ME)
          ) FROM polls pl WHERE pl.post_id = p.id) AS poll,
         b.id AS business_id, b.name AS business_name, b.category AS business_category
  FROM posts p
  JOIN users u ON u.id = p.user_id
  LEFT JOIN businesses b ON b.user_id = u.id
`;

function postQuery(meId) {
  return POST_SELECT.replaceAll('$ME', String(Number(meId) || 0));
}

/* Scheduled posts stay invisible to everyone except their author until
   publish_at is reached. Append this to WHERE clauses over posts (alias p)
   so listings, search and detail views all share the same rule. */
function visibleSql(meId) {
  const me = Number(meId) || 0;
  return `(p.publish_at IS NULL OR p.publish_at <= now() OR p.user_id = ${me})`;
}

/* Media attachments: images for top-level posts in every board, plus one
   music file on home / free-booth posts. Files are sent as base64 inside
   the JSON body and the declared type is cross-checked against the
   file's magic bytes. */
const MEDIA_TYPES = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
const MEDIA_MAX_PER_POST = 4;
const MEDIA_MAX_BYTES = 5 * 1024 * 1024;

function sniffImageMime(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf.length >= 6 && buf.subarray(0, 6).toString('ascii').startsWith('GIF8')) return 'image/gif';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
  return null;
}

/* Returns { items: [{mime, data(Buffer)}] } or { error } for a media list. */
function validateMedia(input) {
  if (input === undefined || input === null) return { items: [] };
  if (!Array.isArray(input)) return { error: 'media must be an array' };
  if (input.length > MEDIA_MAX_PER_POST) {
    return { error: `at most ${MEDIA_MAX_PER_POST} images per post` };
  }
  const items = [];
  for (const m of input) {
    if (!m || !MEDIA_TYPES.includes(m.mime) || typeof m.data !== 'string') {
      return { error: 'images must be jpeg, png, gif or webp' };
    }
    const buf = Buffer.from(m.data, 'base64');
    if (!buf.length || buf.length > MEDIA_MAX_BYTES) {
      return { error: 'each image must be at most 5MB' };
    }
    if (sniffImageMime(buf) !== m.mime) {
      return { error: 'image data does not match its declared type' };
    }
    items.push({ mime: m.mime, data: buf });
  }
  return { items };
}

/* Music attachments (all boards): one file per post, at most 10MB,
   mp3 / m4a / wav / ogg. Browsers report the same format under several
   mime names (audio/x-m4a, audio/wave, ...), so declared types are first
   mapped to a format kind; the canonical mime of that kind is what gets
   stored and served. */
const AUDIO_MAX_BYTES = 10 * 1024 * 1024;
const AUDIO_MIME_KIND = {
  'audio/mpeg': 'mp3',
  'audio/mp4': 'm4a', 'audio/x-m4a': 'm4a', 'audio/m4a': 'm4a',
  'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/wave': 'wav',
  'audio/ogg': 'ogg',
};
const AUDIO_KIND_MIME = { mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', ogg: 'audio/ogg' };

function sniffAudioKind(buf) {
  // MP3: an ID3 tag, or an MPEG audio frame sync (0xFF, then 111xxxxx).
  if (buf.length >= 3 && buf.subarray(0, 3).toString('ascii') === 'ID3') return 'mp3';
  if (buf.length >= 2 && buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0) return 'mp3';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WAVE') return 'wav';
  if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === 'OggS') return 'ogg';
  if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buf.subarray(8, 12).toString('ascii');
    if (brand.startsWith('M4A') || brand.startsWith('M4B') || brand.startsWith('M4P')) return 'm4a';
  }
  return null;
}

/* Returns { item: {mime, data(Buffer)} | null } or { error } for the
   single optional music file of a post. maxBytes defaults to the post
   attachment limit; catalog track uploads allow a larger file. */
function validateAudio(input, maxBytes = AUDIO_MAX_BYTES) {
  if (input === undefined || input === null) return { item: null };
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'music must be a single file' };
  }
  const kind = AUDIO_MIME_KIND[input.mime];
  if (!kind || typeof input.data !== 'string') {
    return { error: 'music must be mp3, m4a, wav or ogg' };
  }
  const buf = Buffer.from(input.data, 'base64');
  if (!buf.length || buf.length > maxBytes) {
    return { error: `music must be at most ${Math.round(maxBytes / 1024 / 1024)}MB` };
  }
  if (sniffAudioKind(buf) !== kind) {
    return { error: 'music data does not match its declared type' };
  }
  return { item: { mime: AUDIO_KIND_MIME[kind], data: buf } };
}

/* Video attachments (all boards): one file per post, at most 50MB,
   mp4 / webm / mov. A video excludes images on the same post (the two
   are alternatives); it may be combined with one music file. As with
   audio, the declared type is mapped to a format kind and the canonical
   mime of that kind is stored. mp4 and mov share the ISO-BMFF container
   and are told apart by the ftyp brand ('qt' = QuickTime / mov). */
const VIDEO_MAX_BYTES = 50 * 1024 * 1024;
const VIDEO_MIME_KIND = {
  'video/mp4': 'mp4',
  'video/quicktime': 'mov',
  'video/webm': 'webm',
};
const VIDEO_KIND_MIME = { mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm' };

function sniffVideoKind(buf) {
  // WebM / Matroska: EBML header 1A 45 DF A3.
  if (buf.length >= 4 && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) return 'webm';
  // ISO-BMFF (mp4 / mov): a size, then 'ftyp' at offset 4, then a brand.
  if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buf.subarray(8, 12).toString('ascii');
    if (brand.startsWith('qt')) return 'mov';
    return 'mp4';
  }
  return null;
}

/* Returns { item: {mime, data(Buffer)} | null } or { error } for the
   single optional video file of a post. */
function validateVideo(input) {
  if (input === undefined || input === null) return { item: null };
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'video must be a single file' };
  }
  const kind = VIDEO_MIME_KIND[input.mime];
  if (!kind || typeof input.data !== 'string') {
    return { error: 'video must be mp4, webm or mov' };
  }
  const buf = Buffer.from(input.data, 'base64');
  if (!buf.length || buf.length > VIDEO_MAX_BYTES) {
    return { error: 'video must be at most 50MB' };
  }
  if (sniffVideoKind(buf) !== kind) {
    return { error: 'video data does not match its declared type' };
  }
  return { item: { mime: VIDEO_KIND_MIME[kind], data: buf } };
}

/* Sends a buffer with single-range support so audio players can seek.
   Shared by post media and catalog track streaming. */
function sendBufferWithRange(req, res, buf, mime) {
  res.setHeader('Content-Type', mime);
  res.setHeader('Cache-Control', 'private, max-age=86400');
  res.setHeader('Accept-Ranges', 'bytes');
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (m[1] !== '' || m[2] !== '')) {
    let start, end;
    if (m[1] === '') {          // suffix range: the last N bytes
      start = Math.max(0, buf.length - Number(m[2]));
      end = buf.length - 1;
    } else {
      start = Number(m[1]);
      end = m[2] === '' ? buf.length - 1 : Math.min(Number(m[2]), buf.length - 1);
    }
    if (start > end || start >= buf.length) {
      res.setHeader('Content-Range', `bytes */${buf.length}`);
      return res.status(416).end();
    }
    res.status(206);
    res.setHeader('Content-Range', `bytes ${start}-${end}/${buf.length}`);
    return res.send(buf.subarray(start, end + 1));
  }
  return res.send(buf);
}

/* Returns { options: [..] } or { error } for a poll definition. */
function validatePoll(input) {
  if (input === undefined || input === null) return { options: null };
  const raw = input && Array.isArray(input.options) ? input.options : null;
  if (!raw) return { error: 'poll options required' };
  const options = raw.map((o) => String(o || '').trim().slice(0, 50)).filter(Boolean);
  if (options.length < 2 || options.length > 4 || options.length !== raw.length) {
    return { error: 'a poll needs 2 to 4 non-empty options' };
  }
  return { options };
}

/* Validates a catalog-track attachment for a post. Only tracks that are
   currently listed (status = 'active') can be newly attached; the stored
   JSON is canonicalised server-side so titles/artists cannot be spoofed. */
async function validateLibraryMusic(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || input.type !== 'library') {
    return { error: 'invalid music attachment' };
  }
  const trackId = Number(input.trackId);
  if (!Number.isInteger(trackId) || trackId <= 0) {
    return { error: 'invalid music attachment' };
  }
  const { rows } = await pool.query(
    "SELECT id, title, artist, category, media_kind, program, artwork_media_id FROM tracks WHERE id = $1 AND status = 'active'",
    [trackId]
  );
  if (!rows[0]) return { error: 'track is not available' };
  const tr = rows[0];
  return {
    value: {
      type: 'library',
      trackId: tr.id,
      title: tr.title,
      artist: tr.artist,
      category: tr.category,
      mediaKind: tr.media_kind || 'audio',
      program: tr.program || 'artist',
      artwork: tr.artwork_media_id ? `/api/tracks/${tr.id}/artwork` : null,
    },
  };
}

app.post('/api/posts', authRequired, async (req, res) => {
  const { body, linkUrl, priceText, isPr, parentId, board, media, audio, video, poll, publishAt, music } = req.body || {};
  const text = String(body || '').trim();
  if (text.length > POST_LIMIT_PAID) {
    return res.status(400).json({ error: `post is too long (max ${POST_LIMIT_PAID} chars)` });
  }
  let parent = null;
  let postBoard = board === 'free' ? 'free' : board === 'special' ? 'special' : 'home';
  if (parentId) {
    // Replies inherit the board of the post they answer, so a booth thread
    // stays in its booth and everyone can keep replying there. A post that
    // is still scheduled can only be answered by its own author.
    const { rows } = await pool.query(
      `SELECT id, board FROM posts WHERE id = $1 AND NOT hidden
         AND (publish_at IS NULL OR publish_at <= now() OR user_id = $2)`,
      [parentId, req.user.id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'parent post not found' });
    parent = rows[0].id;
    postBoard = rows[0].board;
  }
  const link = linkUrl ? String(linkUrl).slice(0, 500) : null;
  if (link && !/^https?:\/\//i.test(link)) {
    return res.status(400).json({ error: 'link must be an http(s) URL' });
  }

  /* Attachments live on top-level posts only (replies never carry them):
     images, one music file and one video file in every board. A video
     and images are alternatives on the same post (never both); a music
     file may accompany either. Polls and scheduling remain special-booth
     only; fields a board does not support are ignored. */
  let mediaItems = [];
  let audioItem = null;
  let videoItem = null;
  let pollOptions = null;
  let publishAtTs = null;
  let musicLib = null;
  if (!parent) {
    const mv = validateMedia(media);
    if (mv.error) return res.status(400).json({ error: mv.error });
    mediaItems = mv.items;
    const av = validateAudio(audio);
    if (av.error) return res.status(400).json({ error: av.error });
    audioItem = av.item;
    const vv = validateVideo(video);
    if (vv.error) return res.status(400).json({ error: vv.error });
    videoItem = vv.item;
    if (videoItem && mediaItems.length) {
      return res.status(400).json({ error: 'a post cannot carry both a video and images' });
    }
    if (music !== undefined && music !== null) {
      const lv = await validateLibraryMusic(music);
      if (lv.error) return res.status(400).json({ error: lv.error });
      musicLib = lv.value;
    }
    if (postBoard === 'special') {
      const pv = validatePoll(poll);
      if (pv.error) return res.status(400).json({ error: pv.error });
      pollOptions = pv.options;
      if (publishAt) {
        const when = new Date(publishAt);
        if (Number.isNaN(when.getTime())) {
          return res.status(400).json({ error: 'invalid publish time' });
        }
        if (when.getTime() > Date.now() + 365 * 24 * 3600 * 1000) {
          return res.status(400).json({ error: 'publish time is too far in the future' });
        }
        // A time in the past simply publishes immediately.
        if (when.getTime() > Date.now()) publishAtTs = when.toISOString();
      }
    }
  }
  if (!text && !mediaItems.length && !audioItem && !videoItem && !pollOptions && !musicLib) {
    return res.status(400).json({ error: 'post body required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `INSERT INTO posts (user_id, body, link_url, price_text, is_pr, parent_id, board, publish_at, music)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
      [req.user.id, text, link, priceText ? String(priceText).slice(0, 60) : null, !!isPr, parent, postBoard, publishAtTs,
       musicLib ? JSON.stringify(musicLib) : null]
    );
    const postId = rows[0].id;
    for (const item of mediaItems) {
      await client.query(
        "INSERT INTO media (post_id, user_id, mime, kind, data) VALUES ($1, $2, $3, 'image', $4)",
        [postId, req.user.id, item.mime, item.data]
      );
    }
    if (audioItem) {
      await client.query(
        "INSERT INTO media (post_id, user_id, mime, kind, data) VALUES ($1, $2, $3, 'audio', $4)",
        [postId, req.user.id, audioItem.mime, audioItem.data]
      );
    }
    if (videoItem) {
      await client.query(
        "INSERT INTO media (post_id, user_id, mime, kind, data) VALUES ($1, $2, $3, 'video', $4)",
        [postId, req.user.id, videoItem.mime, videoItem.data]
      );
    }
    if (pollOptions) {
      await client.query(
        'INSERT INTO polls (post_id, options) VALUES ($1, $2)',
        [postId, JSON.stringify(pollOptions)]
      );
    }
    await client.query('COMMIT');
    if (parent) {
      // A reply notifies the author of the post it answers.
      const { rows: prow } = await pool.query('SELECT user_id FROM posts WHERE id = $1', [parent]);
      if (prow[0]) notify(prow[0].user_id, req.user.id, 'reply', parent);
    }
    const { rows: full } = await pool.query(postQuery(req.user.id) + ' WHERE p.id = $1', [postId]);
    res.status(201).json({ post: full[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/* Serves one attachment (image, music or video). Media of hidden posts
   is not served, and media of a still-scheduled post is visible only to
   its author. Single-range requests are honoured so the audio and video
   players can seek. */
app.get('/api/media/:id', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const { rows } = await pool.query(
    `SELECT m.mime, m.data FROM media m JOIN posts p ON p.id = m.post_id
     WHERE m.id = $1 AND NOT p.hidden
       AND (p.publish_at IS NULL OR p.publish_at <= now() OR p.user_id = $2)`,
    [req.params.id, meId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'media not found' });
  sendBufferWithRange(req, res, rows[0].data, rows[0].mime);
});

/* One vote per user per poll; a second vote is rejected. */
app.post('/api/posts/:id/vote', authRequired, async (req, res) => {
  const postId = Number(req.params.id);
  const optionIndex = Number((req.body || {}).optionIndex);
  const { rows } = await pool.query(
    `SELECT pl.id, pl.options FROM polls pl JOIN posts p ON p.id = pl.post_id
     WHERE pl.post_id = $1 AND NOT p.hidden
       AND (p.publish_at IS NULL OR p.publish_at <= now() OR p.user_id = $2)`,
    [postId, req.user.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'poll not found' });
  const poll = rows[0];
  if (!Number.isInteger(optionIndex) || optionIndex < 0 || optionIndex >= poll.options.length) {
    return res.status(400).json({ error: 'invalid option' });
  }
  try {
    await pool.query(
      'INSERT INTO poll_votes (poll_id, user_id, option_index) VALUES ($1, $2, $3)',
      [poll.id, req.user.id, optionIndex]
    );
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'already voted' });
    throw e;
  }
  const { rows: full } = await pool.query(postQuery(req.user.id) + ' WHERE p.id = $1', [postId]);
  res.json({ post: full[0] });
});

app.get('/api/posts/:id', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const { rows } = await pool.query(
    postQuery(meId) + ` WHERE p.id = $1 AND NOT p.hidden AND ${visibleSql(meId)}`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'post not found' });
  const { rows: replies } = await pool.query(
    postQuery(meId) + ` WHERE p.parent_id = $1 AND NOT p.hidden AND ${visibleSql(meId)} ORDER BY p.created_at ASC`,
    [req.params.id]
  );
  res.json({ post: rows[0], replies });
});

app.delete('/api/posts/:id', authRequired, async (req, res) => {
  const { rowCount } = await pool.query(
    'DELETE FROM posts WHERE id = $1 AND user_id = $2',
    [req.params.id, req.user.id]
  );
  if (!rowCount) return res.status(404).json({ error: 'post not found or not yours' });
  res.json({ ok: true });
});

/* ----------------------------- notifications ----------------------------- */
/* The basic "come back" mechanism: follows, likes, reposts and replies
   create one notification row for the recipient, who sees an unread
   badge in the header and a list under 通知. Nothing is pushed, emailed
   or collected — the rows are the whole feature. Self-actions never
   notify (also enforced by a CHECK on the table). */
async function notify(recipientId, actorId, type, postId) {
  if (!recipientId || recipientId === actorId) return;
  try {
    await pool.query(
      'INSERT INTO notifications (user_id, actor_id, type, post_id) VALUES ($1, $2, $3, $4)',
      [recipientId, actorId, type, postId || null]
    );
  } catch (e) {
    if (e.code !== '23505') console.error('notify failed', e); // duplicate event: already recorded
  }
}

async function unnotify(recipientId, actorId, type, postId) {
  try {
    await pool.query(
      'DELETE FROM notifications WHERE user_id = $1 AND actor_id = $2 AND type = $3 AND COALESCE(post_id, 0) = $4',
      [recipientId, actorId, type, postId || 0]
    );
  } catch (e) { console.error('unnotify failed', e); }
}

app.get('/api/notifications', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT n.id, n.type, n.post_id, n.read_at, n.created_at,
            a.id AS actor_id, a.username AS actor_username,
            a.display_name AS actor_name, a.is_official AS actor_official,
            a.is_celebrity AS actor_celebrity,
            LEFT(p.body, 80) AS post_excerpt
     FROM notifications n
     JOIN users a ON a.id = n.actor_id
     LEFT JOIN posts p ON p.id = n.post_id
     WHERE n.user_id = $1
     ORDER BY n.created_at DESC, n.id DESC LIMIT 50`,
    [req.user.id]
  );
  const { rows: c } = await pool.query(
    'SELECT COUNT(*)::int AS n FROM notifications WHERE user_id = $1 AND read_at IS NULL',
    [req.user.id]
  );
  res.json({ notifications: rows, unread_count: c[0].n });
});

app.post('/api/notifications/read', authRequired, async (req, res) => {
  await pool.query(
    'UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL',
    [req.user.id]
  );
  res.json({ ok: true });
});

function toggle(table, notifyType) {
  return async (req, res) => {
    const postId = req.params.id;
    const { rows } = await pool.query(
      `SELECT id, user_id AS author_id FROM posts WHERE id = $1 AND NOT hidden
         AND (publish_at IS NULL OR publish_at <= now() OR user_id = $2)`,
      [postId, req.user.id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'post not found' });
    const authorId = rows[0].author_id;
    const del = await pool.query(
      `DELETE FROM ${table} WHERE user_id = $1 AND post_id = $2`,
      [req.user.id, postId]
    );
    let active = false;
    if (!del.rowCount) {
      await pool.query(`INSERT INTO ${table} (user_id, post_id) VALUES ($1, $2)`, [req.user.id, postId]);
      active = true;
      if (notifyType) notify(authorId, req.user.id, notifyType, Number(postId));
    } else if (notifyType) {
      unnotify(authorId, req.user.id, notifyType, Number(postId));
    }
    const { rows: c } = await pool.query(
      `SELECT COUNT(*)::int AS n FROM ${table} WHERE post_id = $1`, [postId]
    );
    res.json({ active, count: c[0].n });
  };
}
app.post('/api/posts/:id/like', authRequired, toggle('likes', 'like'));
app.post('/api/posts/:id/repost', authRequired, toggle('reposts', 'repost'));
app.post('/api/posts/:id/save', authRequired, toggle('saves'));

app.get('/api/saved', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    postQuery(req.user.id) +
    ` JOIN saves s ON s.post_id = p.id WHERE s.user_id = $1 AND NOT p.hidden AND ${visibleSql(req.user.id)} ORDER BY s.created_at DESC LIMIT 50`,
    [req.user.id]
  );
  res.json({ posts: rows });
});

/* ------------------------------- timelines ------------------------------- */

app.get('/api/timeline/:kind', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const kind = req.params.kind;
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  let sql, params = [limit];
  const base = postQuery(meId);
  const vis = `AND ${visibleSql(meId)}`;
  if (kind === 'free') {
    // Free booth: a public board. Every top-level booth post is shown to
    // everyone, regardless of follows, and everyone can reply.
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'free' ${vis} ORDER BY p.created_at DESC LIMIT $1`;
  } else if (kind === 'special') {
    // Special booth: the media-centred board (images, polls, scheduled
    // posts). Same public reach as the free booth; scheduled posts appear
    // here only for their author until their publish time arrives.
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'special' ${vis} ORDER BY p.created_at DESC LIMIT $1`;
  } else if (kind === 'latest') {
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'home' ${vis} ORDER BY p.created_at DESC LIMIT $1`;
  } else if (kind === 'pr') {
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'home' AND p.is_pr ${vis} ORDER BY p.created_at DESC LIMIT $1`;
  } else if (kind === 'following') {
    if (!req.user) return res.status(401).json({ error: 'login required' });
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'home' ${vis}
                   AND (p.user_id = $2 OR p.user_id IN
                        (SELECT followee_id FROM follows WHERE follower_id = $2))
                   ORDER BY p.created_at DESC LIMIT $1`;
    params = [limit, req.user.id];
  } else if (kind === 'recommended') {
    // Real engagement counts only: likes + 2*reposts + replies, with recency decay.
    sql = base + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND p.board = 'home' ${vis}
                   ORDER BY (
                     (SELECT COUNT(*) FROM likes WHERE post_id = p.id)
                     + 2 * (SELECT COUNT(*) FROM reposts WHERE post_id = p.id)
                     + (SELECT COUNT(*) FROM posts r WHERE r.parent_id = p.id AND NOT r.hidden)
                   ) DESC, p.created_at DESC LIMIT $1`;
  } else {
    return res.status(400).json({ error: 'unknown timeline' });
  }
  const { rows } = await pool.query(sql, params);
  res.json({ posts: rows });
});

/* ------------------------------ discover feed ---------------------------- */
/* The "keep browsing" mechanism of the large platforms, in a simple
   form: one mixed feed, separate from the chronological following
   timeline, that blends posts from outside the reader's follows with
   Business Plaza listings and works-catalog entries, so a visitor
   always has something else to look at. Ranking is deliberately
   simple and explainable: reactions (likes + 2*reposts + replies)
   weighted x3 plus a freshness term that decays to zero over 48
   hours. Listings and works carry no reactions, so they rank on
   freshness alone (x0.9, plus a small base so a brand-new listing can
   appear). No personal data is used for the ranking — the same feed
   is computed for everyone. */
function freshnessScore(createdAt) {
  const ageHours = (Date.now() - new Date(createdAt).getTime()) / 3600000;
  return Math.max(0, 48 - ageHours);
}

app.get('/api/discover', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  const vis = `AND ${visibleSql(meId)}`;

  const { rows: posts } = await pool.query(
    postQuery(meId) + ` WHERE p.parent_id IS NULL AND NOT p.hidden ${vis}
      ORDER BY p.created_at DESC LIMIT 80`
  );
  const { rows: businesses } = await pool.query(
    `SELECT b.id, b.name, b.category, b.intro, b.shop_url, b.created_at,
            u.username, u.display_name, u.is_official
     FROM businesses b JOIN users u ON u.id = b.user_id
     ORDER BY b.created_at DESC LIMIT 30`
  );
  const { rows: tracks } = await pool.query(
    TRACK_SELECT + ` WHERE tr.status = 'active' ORDER BY tr.created_at DESC LIMIT 30`
  );

  const items = [];
  for (const p of posts) {
    const engagement = (p.like_count || 0) + 2 * (p.repost_count || 0) + (p.reply_count || 0);
    items.push({
      kind: 'post', created_at: p.created_at,
      score: engagement * 3 + freshnessScore(p.created_at),
      post: p,
    });
  }
  for (const b of businesses) {
    items.push({
      kind: 'business', created_at: b.created_at,
      score: freshnessScore(b.created_at) * 0.9 + 2,
      business: b,
    });
  }
  for (const tr of tracks) {
    items.push({
      kind: 'track', created_at: tr.created_at,
      score: freshnessScore(tr.created_at) * 0.9 + 2,
      track: trackJson(tr),
    });
  }
  items.sort((a, b) =>
    (b.score - a.score) || (new Date(b.created_at) - new Date(a.created_at)));
  res.json({ items: items.slice(0, limit) });
});

/* ------------------------------ video feed ------------------------------- */
/* TikTok-style vertical feed: every public top-level post that carries a
   video, across all boards, newest first. The scheduled-post visibility
   rule is shared with the timelines, so a not-yet-published video post
   appears here only for its author. */
app.get('/api/videos', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  const { rows } = await pool.query(
    postQuery(meId) + ` WHERE p.parent_id IS NULL AND NOT p.hidden AND ${visibleSql(meId)}
      AND EXISTS (SELECT 1 FROM media m WHERE m.post_id = p.id AND m.kind = 'video')
      ORDER BY p.created_at DESC LIMIT $1`,
    [limit]
  );
  res.json({ posts: rows });
});

/* ------------------------------ users/follow ------------------------------ */

/* Friend search: people who share your interest categories.
   When you have not picked any interests yet, official accounts and the
   most-followed users come first instead. */
app.get('/api/users/recommended', authRequired, async (req, res) => {
  const mine = Array.isArray(req.user.interests) ? req.user.interests : [];
  // ?type=celebrity narrows the list to public-figure accounts.
  const celebOnly = req.query.type === 'celebrity';
  const { rows } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.bio, u.is_official, u.is_celebrity, u.interests,
            (SELECT COUNT(*) FROM follows WHERE followee_id = u.id)::int AS follower_count,
            EXISTS(SELECT 1 FROM follows WHERE follower_id = $1 AND followee_id = u.id)::bool AS is_following,
            (EXISTS(SELECT 1 FROM follows WHERE follower_id = $1 AND followee_id = u.id)
             AND EXISTS(SELECT 1 FROM follows WHERE follower_id = u.id AND followee_id = $1))::bool AS is_friend,
            (SELECT COUNT(*) FROM jsonb_array_elements_text(u.interests) AS x(v)
              WHERE x.v = ANY($2::text[]))::int AS match_count,
            ARRAY(SELECT x.v FROM jsonb_array_elements_text(u.interests) AS x(v)
              WHERE x.v = ANY($2::text[])) AS shared_interests
     FROM users u
     WHERE u.id <> $1 ${celebOnly ? 'AND u.is_celebrity' : ''}
     ORDER BY match_count DESC, u.is_celebrity DESC, u.is_official DESC, follower_count DESC, u.id ASC
     LIMIT 10`,
    [req.user.id, mine]
  );
  res.json({ users: rows });
});

app.get('/api/users/:username', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const { rows } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.bio, u.lang, u.is_official, u.is_celebrity, u.interests, u.created_at,
            (SELECT COUNT(*) FROM follows WHERE followee_id = u.id)::int AS follower_count,
            (SELECT COUNT(*) FROM follows WHERE follower_id = u.id)::int AS following_count,
            EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)::bool AS is_following,
            (EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)
             AND EXISTS(SELECT 1 FROM follows WHERE follower_id = u.id AND followee_id = $2))::bool AS is_friend,
            b.id AS business_id, b.name AS business_name, b.category AS business_category,
            b.intro AS business_intro, b.shop_url AS business_shop_url
     FROM users u LEFT JOIN businesses b ON b.user_id = u.id
     WHERE u.username = $1`,
    [req.params.username, meId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'user not found' });
  const { rows: posts } = await pool.query(
    postQuery(meId) + ` WHERE p.user_id = $1 AND p.parent_id IS NULL AND NOT p.hidden AND ${visibleSql(meId)} ORDER BY p.created_at DESC LIMIT 50`,
    [rows[0].id]
  );
  res.json({ user: rows[0], posts });
});

app.post('/api/users/:id/follow', authRequired, async (req, res) => {
  const target = Number(req.params.id);
  if (target === req.user.id) return res.status(400).json({ error: 'cannot follow yourself' });
  const { rows } = await pool.query('SELECT id FROM users WHERE id = $1', [target]);
  if (!rows[0]) return res.status(404).json({ error: 'user not found' });
  const del = await pool.query(
    'DELETE FROM follows WHERE follower_id = $1 AND followee_id = $2',
    [req.user.id, target]
  );
  let following = false;
  if (!del.rowCount) {
    await pool.query('INSERT INTO follows (follower_id, followee_id) VALUES ($1, $2)', [req.user.id, target]);
    following = true;
    notify(target, req.user.id, 'follow', null);
  } else {
    unnotify(target, req.user.id, 'follow', null);
  }
  const { rows: c } = await pool.query(
    'SELECT COUNT(*)::int AS n FROM follows WHERE followee_id = $1', [target]
  );
  res.json({ following, followerCount: c[0].n });
});

/* Follower / following lists for the connections screen.
   :id is the numeric user id whose connections are listed; is_following is
   relative to the requester. Newest follows first. */
function connectionsHandler(kind) {
  return async (req, res) => {
    const target = Number(req.params.id);
    const meId = req.user ? req.user.id : 0;
    const { rows: exists } = await pool.query('SELECT id FROM users WHERE id = $1', [target]);
    if (!exists[0]) return res.status(404).json({ error: 'user not found' });
    const join = kind === 'followers'
      ? 'JOIN follows f ON f.follower_id = u.id WHERE f.followee_id = $1'
      : 'JOIN follows f ON f.followee_id = u.id WHERE f.follower_id = $1';
    const { rows } = await pool.query(
      `SELECT u.id, u.username, u.display_name, u.bio, u.is_official, u.is_celebrity, u.interests,
              (SELECT COUNT(*) FROM follows WHERE followee_id = u.id)::int AS follower_count,
              EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)::bool AS is_following,
              (EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)
               AND EXISTS(SELECT 1 FROM follows WHERE follower_id = u.id AND followee_id = $2))::bool AS is_friend
       FROM users u ${join}
       ORDER BY f.created_at DESC, u.id DESC LIMIT 100`,
      [target, meId]
    );
    res.json({ users: rows });
  };
}
app.get('/api/users/:id/followers', authOptional, connectionsHandler('followers'));
app.get('/api/users/:id/following', authOptional, connectionsHandler('following'));

/* ----------------------------- search & trends ---------------------------- */

app.get('/api/search', authOptional, async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.json({ posts: [], users: [] });
  const meId = req.user ? req.user.id : 0;
  const like = '%' + q.replace(/[%_]/g, '') + '%';
  const { rows: posts } = await pool.query(
    postQuery(meId) + ` WHERE NOT p.hidden AND ${visibleSql(meId)} AND p.body ILIKE $1 ORDER BY p.created_at DESC LIMIT 50`,
    [like]
  );
  const { rows: users } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.bio, u.is_official, u.is_celebrity, u.interests,
            (SELECT COUNT(*) FROM follows WHERE followee_id = u.id)::int AS follower_count,
            EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)::bool AS is_following,
            (EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)
             AND EXISTS(SELECT 1 FROM follows WHERE follower_id = u.id AND followee_id = $2))::bool AS is_friend
     FROM users u
     WHERE u.username ILIKE $1 OR u.display_name ILIKE $1 LIMIT 20`,
    [like, meId]
  );
  res.json({ posts, users });
});

app.get('/api/trends', async (_req, res) => {
  // Hashtag trends computed from real post data (last 7 days). No seeded numbers.
  const { rows } = await pool.query(`
    SELECT tag, COUNT(*)::int AS post_count
    FROM (
      SELECT lower((regexp_matches(body, '#[^\\s#]+', 'g'))[1]) AS tag
      FROM posts
      WHERE NOT hidden AND (publish_at IS NULL OR publish_at <= now())
        AND created_at > now() - interval '7 days'
    ) t
    GROUP BY tag ORDER BY post_count DESC, tag ASC LIMIT 10
  `);
  res.json({ trends: rows });
});

/* -------------------------------- business -------------------------------- */

const CATEGORIES = ['物販', 'アフィリエイト', '占い・鑑定', '競馬情報', 'デジタル商品', 'サービス', 'その他'];

app.get('/api/plaza', async (req, res) => {
  const cat = req.query.category;
  const params = [];
  let where = '';
  if (cat && CATEGORIES.includes(cat)) { where = 'WHERE b.category = $1'; params.push(cat); }
  const { rows: businesses } = await pool.query(
    `SELECT b.id, b.name, b.category, b.intro, b.shop_url, b.created_at,
            u.username, u.display_name, u.is_official
     FROM businesses b JOIN users u ON u.id = b.user_id
     ${where} ORDER BY b.created_at ASC`,
    params
  );
  const { rows: counts } = await pool.query(
    'SELECT category, COUNT(*)::int AS n FROM businesses GROUP BY category'
  );
  const { rows: prPosts } = await pool.query(
    postQuery(0) + ` WHERE p.is_pr AND NOT p.hidden AND ${visibleSql(0)} AND b.id IS NOT NULL ORDER BY p.created_at DESC LIMIT 20`
  );
  res.json({ businesses, counts, prPosts });
});

app.post('/api/business', authRequired, async (req, res) => {
  const { name, category, intro, shopUrl } = req.body || {};
  if (!name || String(name).length > 80) return res.status(400).json({ error: 'business name required (max 80 chars)' });
  if (!CATEGORIES.includes(category)) return res.status(400).json({ error: 'invalid category' });
  const url = shopUrl ? String(shopUrl).slice(0, 500) : null;
  if (url && !/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'shop URL must be http(s)' });
  const { rows } = await pool.query(
    `INSERT INTO businesses (user_id, name, category, intro, shop_url)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (user_id) DO UPDATE SET name = EXCLUDED.name, category = EXCLUDED.category,
       intro = EXCLUDED.intro, shop_url = EXCLUDED.shop_url
     RETURNING *`,
    [req.user.id, String(name), category, String(intro || '').slice(0, 300), url]
  );
  res.json({ business: rows[0] });
});

app.delete('/api/business', authRequired, async (req, res) => {
  await pool.query('DELETE FROM businesses WHERE user_id = $1', [req.user.id]);
  res.json({ ok: true });
});

/* ------------------------- pricing (free model) ------------------------- */
/* PRICING MODEL (user decision, 2026-12-20): Loop is a free venue.
   The paid plan tiers (Plus / Premium / Super / Ultra) are ABOLISHED —
   every feature is free for everyone, including the ones the tiers
   used to gate (2,000-character posts, post editing, priority
   display). The operator's only revenue is a commission: when a
   product sells inside Loop (Business Plaza or the works catalog),
   10% of the sale amount is the operator fee, charged to the seller.

   Collection starts only when the payment feature goes live. While
   payments are not connected, NOTHING is charged at all — not even
   the commission — so Loop is completely free today, fees included.
   No charge is made and no card is collected anywhere in this file.

   The sales ledger further down is the preparation for collection:
   every in-Loop sale can be recorded with its fee amount so the
   totals are ready the day payments open. Recording never charges
   anyone (rows stay in status 'recorded'). */

const PRICING = {
  model: 'free_with_sales_commission',
  currency: 'JPY',
  commissionRate: 0.10,
  commissionAppliesTo: ['plaza', 'catalog'],
  billing: 'not_started',
};

const ALL_FEATURES_JA = [
  '投稿（最大2,000字）・投稿の編集・返信・いいね・リポスト・保存',
  '友達サーチとおすすめユーザー、1対1チャット・グループチャット',
  'フリーブース／専用ブースの利用、ライブ配信、友達同士の音声通話',
  'ビジネス広場への登録',
  '作品カタログへの登録・掲載',
  '興味カテゴリ設定',
];
const ALL_FEATURES_EN = [
  'Posts (up to 2,000 chars), post editing, replies, likes, reposts and saves',
  'Friend search & recommended users, 1-to-1 chat and group chat',
  'Free Booth / Special Booth, live streaming, voice calls between friends',
  'Business Plaza listing',
  'Works catalog registration and listing',
  'Interest categories',
];

/* Kept for response compatibility: older clients render data.plans as
   plan cards. There is exactly one entry now — the free model. */
const PLANS = [
  { id: 'free', name: 'Free', monthly: 0, yearly: 0,
    perks_ja: ALL_FEATURES_JA,
    perks_en: ALL_FEATURES_EN,
    note_ja: '有料プランはありません。Loopの全機能が無料で使えます。',
    note_en: 'There are no paid plans. Every Loop feature is free.' },
];

app.get('/api/plans', (_req, res) => {
  res.json({
    model: PRICING.model,
    billing: PRICING.billing,
    commission: { rate: PRICING.commissionRate, applies_to: PRICING.commissionAppliesTo, currency: PRICING.currency },
    plans: PLANS,
    note: 'Loopの全機能は無料です。現在、料金・手数料は一切発生しません。手数料（Loop内で商品が売れた場合の販売額の10%）の徴収は、決済機能の開通後に始まります。',
  });
});

app.post('/api/plans/:id/subscribe', authRequired, (_req, res) => {
  res.status(410).json({ error: 'paid_plans_discontinued', message: '有料プランは廃止されました。Loopの全機能は無料です。' });
});

/* ------------------------------ sales ledger ---------------------------- */
/* Records one in-Loop sale and the operator fee that applies to it
   (10% of the amount, rounded down to whole yen). This NEVER charges
   anyone — it only writes the record (see the pricing comment above),
   so the ledger is ready to drive collection the day payments open.
   STRIPE INTEGRATION POINT: when payments go live, the checkout /
   webhook flow calls recordSaleLedger for each completed sale and
   then collects fee_amount_jpy from the seller. */
async function recordSaleLedger({ sellerId, buyerId = null, source, itemRef = null, itemTitle = null, amountJpy }) {
  const amount = Math.max(0, Math.floor(Number(amountJpy) || 0));
  const fee = Math.floor(amount * PRICING.commissionRate);
  const { rows } = await pool.query(
    `INSERT INTO sales_ledger (seller_id, buyer_id, source, item_ref, item_title, amount_jpy, fee_rate, fee_amount_jpy)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
    [sellerId, buyerId, source, itemRef, itemTitle, amount, PRICING.commissionRate, fee]
  );
  return rows[0];
}

/* Operator view of the ledger (records and totals). Read-only: there
   is deliberately no endpoint that charges or collects anything. */
app.get('/api/admin/sales-ledger', authRequired, adminRequired, async (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
  const { rows } = await pool.query(
    `SELECT sl.*, su.username AS seller_username, bu.username AS buyer_username
     FROM sales_ledger sl
     JOIN users su ON su.id = sl.seller_id
     LEFT JOIN users bu ON bu.id = sl.buyer_id
     ORDER BY sl.id DESC LIMIT $1`,
    [limit]
  );
  const { rows: totals } = await pool.query(
    `SELECT COUNT(*)::int AS sales_count,
            COALESCE(SUM(amount_jpy), 0)::int AS total_amount_jpy,
            COALESCE(SUM(fee_amount_jpy), 0)::int AS total_fee_jpy
     FROM sales_ledger`
  );
  res.json({ entries: rows, totals: totals[0], commission_rate: PRICING.commissionRate, billing: PRICING.billing });
});

/* --------------------------------- ads ---------------------------------- */
/* Ad slots (user decision, 2026-12-20): the client interleaves the
   active ads into the home timelines and the discover feed at a fixed
   interval, always with a visible 広告 / Ad label. The slots are
   managed by the operator only (admin endpoints below); for now they
   carry the operator's own products and no slot is sold to a third
   party. Serving an ad collects nothing about the reader. */
app.get('/api/ads', async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT id, title, body, link_url, price_text, created_at
     FROM ads WHERE active ORDER BY sort ASC, id ASC LIMIT 20`
  );
  res.json({ ads: rows });
});

app.get('/api/admin/ads', authRequired, adminRequired, async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM ads ORDER BY sort ASC, id ASC');
  res.json({ ads: rows });
});

function cleanAd(body) {
  const title = String((body || {}).title || '').trim().slice(0, 80);
  const text = String((body || {}).body || '').trim().slice(0, 300);
  const link = (body || {}).linkUrl ? String(body.linkUrl).slice(0, 500) : null;
  if (link && !/^https?:\/\//i.test(link)) return { error: 'link URL must be http(s)' };
  const price = (body || {}).priceText ? String(body.priceText).slice(0, 60) : null;
  const sort = Number.isInteger(Number((body || {}).sort)) ? Number(body.sort) : 0;
  return { title, body: text, link_url: link, price_text: price, sort };
}

app.post('/api/admin/ads', authRequired, adminRequired, async (req, res) => {
  const ad = cleanAd(req.body);
  if (ad.error) return res.status(400).json({ error: ad.error });
  if (!ad.title) return res.status(400).json({ error: 'ad title required (max 80 chars)' });
  const { rows } = await pool.query(
    `INSERT INTO ads (title, body, link_url, price_text, sort) VALUES ($1, $2, $3, $4, $5) RETURNING *`,
    [ad.title, ad.body, ad.link_url, ad.price_text, ad.sort]
  );
  res.status(201).json({ ad: rows[0] });
});

app.patch('/api/admin/ads/:id', authRequired, adminRequired, async (req, res) => {
  const id = Number(req.params.id);
  const { rows: cur } = await pool.query('SELECT * FROM ads WHERE id = $1', [id]);
  if (!cur[0]) return res.status(404).json({ error: 'ad not found' });
  const merged = {
    title: req.body && req.body.title !== undefined ? req.body.title : cur[0].title,
    body: req.body && req.body.body !== undefined ? req.body.body : cur[0].body,
    linkUrl: req.body && req.body.linkUrl !== undefined ? req.body.linkUrl : cur[0].link_url,
    priceText: req.body && req.body.priceText !== undefined ? req.body.priceText : cur[0].price_text,
    sort: req.body && req.body.sort !== undefined ? req.body.sort : cur[0].sort,
  };
  const ad = cleanAd(merged);
  if (ad.error) return res.status(400).json({ error: ad.error });
  if (!ad.title) return res.status(400).json({ error: 'ad title required (max 80 chars)' });
  const active = req.body && typeof req.body.active === 'boolean' ? req.body.active : cur[0].active;
  const { rows } = await pool.query(
    `UPDATE ads SET title = $1, body = $2, link_url = $3, price_text = $4, sort = $5, active = $6, updated_at = now()
     WHERE id = $7 RETURNING *`,
    [ad.title, ad.body, ad.link_url, ad.price_text, ad.sort, active, id]
  );
  res.json({ ad: rows[0] });
});

app.delete('/api/admin/ads/:id', authRequired, adminRequired, async (req, res) => {
  const { rowCount } = await pool.query('DELETE FROM ads WHERE id = $1', [Number(req.params.id)]);
  if (!rowCount) return res.status(404).json({ error: 'ad not found' });
  res.json({ ok: true });
});

/* Default ad slots: the operator's own products (Gumroad listings),
   inserted once at startup only while the ads table is completely
   empty, so operator edits and deletions are never overwritten. */
const DEFAULT_ADS = [
  ['Car Repair Shop', '故障診断クイズで進む、整備ショップのブラウザゲーム（英語版）。', 'https://zhixing6.gumroad.com/l/tgcreq', '$5', 1],
  ['SKY DRIFT 3D', '3Dシューティング・フライヤーのブラウザゲーム（英語版）。', 'https://zhixing6.gumroad.com/l/vaggai', '$5', 2],
  ['Solo Books Studio', 'フリーランス向け経理アシスタント（英語版ツール）。', 'https://zhixing6.gumroad.com/l/aslyzb', '$29', 3],
  ['Salon Record Studio', 'サロン向けのセッション記録ツール（英語版）。', 'https://zhixing6.gumroad.com/l/bhmpy', '$29', 4],
  ['Get Paid Studio', 'フリーランスの請求フォローを助けるツール（英語版）。', 'https://zhixing6.gumroad.com/l/biqnja', '$29', 5],
  ['Fusion Mission Designer', '核融合推進ミッションの設計ツール（英語版）。', 'https://zhixing6.gumroad.com/l/fqsbvt', '$29', 6],
];

async function seedDefaultAds() {
  await pool.query(
    `INSERT INTO ads (title, body, link_url, price_text, sort)
     SELECT v.title, v.body, v.link_url, v.price_text, v.sort::int
     FROM (VALUES ($1,$2,$3,$4,$5),($6,$7,$8,$9,$10),($11,$12,$13,$14,$15),
                  ($16,$17,$18,$19,$20),($21,$22,$23,$24,$25),($26,$27,$28,$29,$30))
       AS v(title, body, link_url, price_text, sort)
     WHERE NOT EXISTS (SELECT 1 FROM ads)`,
    DEFAULT_ADS.flat()
  );
}

/* --------------------- creator works catalog (tracks) -------------------- */
/* Free listing for independent artists AND other creators and public
   figures (actors, film directors, comedians, entertainers, athletes,
   ...): they register their own works — songs, voice / audio content
   and video works (films, comedy sketches, performances, ...) — grant
   Loop the licence to attach and stream them inside posts, and every
   user can then attach a listed work to a post in full.
   A work is attachable only while status = 'active'.

   The catalog is split into TWO PROGRAMS (user decision, 2026-12-13):
   'artist' — the artist program, for music artists, listing audio
   works (songs, voice pieces); and 'creator' — the creator /
   public-figure program, for actors, film directors, comedians,
   athletes and other creators / public figures, listing video works
   (films, comedy sketches, performances, ...) mainly, audio works
   also accepted. Attachment, playback and the celebrity badge work
   the same in both programs.

   LISTING FEE: none. Listing used to cost a flat ¥980 per program per
   month, but the pricing model changed (user decision, 2026-12-20 —
   see the pricing section above): Loop is a free venue, so listing
   works is free, with no limit on the number of works per program.
   If a listed work is ever sold inside Loop, the standard 10% sales
   commission applies to that sale (recorded in the sales ledger),
   exactly like a Business Plaza sale.
   Tracks still wait in 'pending_payment' after registration — the
   status name is legacy; it now simply means "awaiting the operator
   check" — and an admin activates them manually after checking (see
   the /api/admin/tracks endpoints). No charge is made and no card is
   collected anywhere. */
const TRACK_LISTING = { feeMonthlyJpy: 0, currency: 'JPY', billing: 'not_started', per: 'program', tracks: 'unlimited', model: 'free' };
const TRACK_AUDIO_MAX_BYTES = 20 * 1024 * 1024;
const TRACK_CATEGORIES = ['music', 'voice', 'other', 'video'];
const TRACK_PROGRAMS = ['artist', 'creator'];

const TRACK_SELECT = `
  SELECT tr.id, tr.owner_id, tr.title, tr.artist, tr.genre, tr.category,
         tr.media_kind, tr.program, tr.media_id, tr.artwork_media_id, tr.consent_at, tr.status, tr.created_at,
         u.username AS owner_username, u.display_name AS owner_name,
         u.is_celebrity AS owner_is_celebrity
  FROM tracks tr JOIN users u ON u.id = tr.owner_id
`;

function trackJson(row) {
  return {
    id: row.id,
    title: row.title,
    artist: row.artist,
    genre: row.genre,
    category: row.category,
    media_kind: row.media_kind || 'audio',
    program: row.program || 'artist',
    status: row.status,
    owner_id: row.owner_id,
    owner_username: row.owner_username,
    owner_name: row.owner_name,
    owner_is_celebrity: !!row.owner_is_celebrity,
    artwork_url: row.artwork_media_id ? `/api/tracks/${row.id}/artwork` : null,
    stream_url: `/api/tracks/${row.id}/stream`,
    consent_at: row.consent_at,
    created_at: row.created_at,
  };
}

/* A track's audio/artwork may be served when the track is listed
   (active), or to its owner / an admin (preview and management). */
function trackVisibleTo(row, user) {
  if (row.status === 'active') return true;
  return !!(user && (user.id === row.owner_id || user.is_admin));
}

app.post('/api/tracks', authRequired, async (req, res) => {
  const { title, artist, genre, category, program, consent, audio, video, artwork } = req.body || {};
  if (consent !== true) {
    return res.status(400).json({ error: 'rights consent is required to register a work' });
  }
  const trTitle = String(title || '').trim().slice(0, 100);
  const trArtist = String(artist || '').trim().slice(0, 100);
  if (!trTitle || !trArtist) {
    return res.status(400).json({ error: 'title and artist are required (max 100 chars)' });
  }
  const trGenre = genre ? String(genre).trim().slice(0, 50) : null;
  let trCategory = TRACK_CATEGORIES.includes(category) ? category : 'music';
  /* The catalog has two programs: 'artist' (music artists, audio
     works) and 'creator' (creators / public figures, video works
     mainly, audio also accepted). An omitted program is inferred from
     the file kind (video -> creator, audio -> artist). */
  if (program != null && !TRACK_PROGRAMS.includes(program)) {
    return res.status(400).json({ error: 'unknown program' });
  }
  let trProgram = program || null;
  /* A work carries exactly one media file: an audio file (song / voice
     piece) or a video file (a video work, which always lands in the
     'video' category). */
  if (audio != null && video != null) {
    return res.status(400).json({ error: 'send either an audio file or a video file, not both' });
  }
  let mediaItem = null;
  let mediaKind = 'audio';
  if (video != null) {
    const vv = validateVideo(video);
    if (vv.error) return res.status(400).json({ error: vv.error });
    mediaItem = vv.item;
    mediaKind = 'video';
    trCategory = 'video';
  } else {
    const av = validateAudio(audio, TRACK_AUDIO_MAX_BYTES);
    if (av.error) return res.status(400).json({ error: av.error });
    if (!av.item) return res.status(400).json({ error: 'an audio or video file is required' });
    if (trCategory === 'video') {
      return res.status(400).json({ error: 'a video work needs a video file' });
    }
    mediaItem = av.item;
  }
  if (!trProgram) trProgram = mediaKind === 'video' ? 'creator' : 'artist';
  if (trProgram === 'artist' && mediaKind === 'video') {
    return res.status(400).json({ error: 'the artist program lists audio works only; video works belong to the creator program' });
  }
  let artworkItem = null;
  if (artwork !== undefined && artwork !== null) {
    const mv = validateMedia([artwork]);
    if (mv.error) return res.status(400).json({ error: mv.error });
    artworkItem = mv.items[0] || null;
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: am } = await client.query(
      "INSERT INTO media (post_id, user_id, mime, kind, data) VALUES (NULL, $1, $2, $3, $4) RETURNING id",
      [req.user.id, mediaItem.mime, mediaKind, mediaItem.data]
    );
    let artworkMediaId = null;
    if (artworkItem) {
      const { rows: im } = await client.query(
        "INSERT INTO media (post_id, user_id, mime, kind, data) VALUES (NULL, $1, $2, 'image', $3) RETURNING id",
        [req.user.id, artworkItem.mime, artworkItem.data]
      );
      artworkMediaId = im[0].id;
    }
    const { rows } = await client.query(
      `INSERT INTO tracks (owner_id, title, artist, genre, category, media_kind, program, media_id, artwork_media_id, consent_at, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), 'pending_payment') RETURNING id`,
      [req.user.id, trTitle, trArtist, trGenre, trCategory, mediaKind, trProgram, am[0].id, artworkMediaId]
    );
    await client.query('COMMIT');
    const { rows: full } = await pool.query(TRACK_SELECT + ' WHERE tr.id = $1', [rows[0].id]);
    res.status(201).json({ track: trackJson(full[0]), listing: TRACK_LISTING });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

app.get('/api/tracks/mine', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    TRACK_SELECT + ' WHERE tr.owner_id = $1 ORDER BY tr.created_at DESC LIMIT 100',
    [req.user.id]
  );
  res.json({ tracks: rows.map(trackJson), listing: TRACK_LISTING });
});

app.delete('/api/tracks/:id', authRequired, async (req, res) => {
  const { rowCount } = await pool.query(
    "UPDATE tracks SET status = 'deleted' WHERE id = $1 AND owner_id = $2 AND status <> 'deleted'",
    [req.params.id, req.user.id]
  );
  if (!rowCount) return res.status(404).json({ error: 'track not found or not yours' });
  res.json({ ok: true });
});

/* Legacy payment endpoint for the old listing fee. Listing is free
   since the 2026-12-20 pricing change, so there is nothing to pay:
   this stays only so older clients get a clear answer instead of a
   404. Tracks stay in 'pending_payment' (awaiting the operator check)
   until an admin activates them. */
app.post('/api/tracks/:id/pay', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id FROM tracks WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'track not found or not yours' });
  res.status(410).json({
    error: 'payment_not_required',
    message: '掲載は無料です。支払いは不要です（掲載は運営の確認後に始まります）。',
    listing: TRACK_LISTING,
  });
});

/* The public library: listed (active) works only, split by program
   ('artist' / 'creator'). q matches title / artist; program, genre
   and category narrow the list exactly. Search and filters apply
   within the selected program. */
app.get('/api/music/library', authOptional, async (req, res) => {
  const q = String(req.query.q || '').trim();
  const genre = String(req.query.genre || '').trim();
  const category = String(req.query.category || '').trim();
  const program = String(req.query.program || '').trim();
  const params = [];
  let where = "WHERE tr.status = 'active'";
  if (program && TRACK_PROGRAMS.includes(program)) {
    params.push(program);
    where += ` AND tr.program = $${params.length}`;
  }
  if (q) {
    params.push('%' + q.replace(/[%_]/g, '') + '%');
    where += ` AND (tr.title ILIKE $${params.length} OR tr.artist ILIKE $${params.length})`;
  }
  if (genre) {
    params.push(genre);
    where += ` AND tr.genre = $${params.length}`;
  }
  if (category && TRACK_CATEGORIES.includes(category)) {
    params.push(category);
    where += ` AND tr.category = $${params.length}`;
  }
  const { rows } = await pool.query(
    TRACK_SELECT + ` ${where} ORDER BY tr.created_at DESC LIMIT 50`, params
  );
  const genreParams = [];
  let genreWhere = "WHERE status = 'active' AND genre IS NOT NULL AND genre <> ''";
  if (program && TRACK_PROGRAMS.includes(program)) {
    genreParams.push(program);
    genreWhere += ` AND program = $${genreParams.length}`;
  }
  const { rows: genres } = await pool.query(
    `SELECT DISTINCT genre FROM tracks ${genreWhere} ORDER BY genre`, genreParams
  );
  res.json({ tracks: rows.map(trackJson), genres: genres.map((g) => g.genre), listing: TRACK_LISTING });
});

/* Streams a work's media file — audio or video, whichever was
   registered (Range supported, so players can seek) — and its artwork
   image. Hidden / deleted / not-yet-paid works are not served to the
   public — existing post cards then show the work as unavailable. */
async function serveTrackFile(req, res, kind) {
  const { rows } = await pool.query(
    `SELECT tr.status, tr.owner_id,
            m.mime AS file_mime, m.data AS file_data,
            a.mime AS art_mime, a.data AS art_data
     FROM tracks tr
     LEFT JOIN media m ON m.id = tr.media_id
     LEFT JOIN media a ON a.id = tr.artwork_media_id
     WHERE tr.id = $1`,
    [req.params.id]
  );
  const row = rows[0];
  if (!row || !trackVisibleTo(row, req.user)) {
    return res.status(404).json({ error: 'track not available' });
  }
  if (kind === 'file') {
    if (!row.file_data) return res.status(404).json({ error: 'track not available' });
    return sendBufferWithRange(req, res, row.file_data, row.file_mime);
  }
  if (!row.art_data) return res.status(404).json({ error: 'no artwork' });
  return sendBufferWithRange(req, res, row.art_data, row.art_mime);
}
app.get('/api/tracks/:id/stream', authOptional, (req, res) => serveTrackFile(req, res, 'file'));
app.get('/api/tracks/:id/artwork', authOptional, (req, res) => serveTrackFile(req, res, 'artwork'));

/* Admin: review registered tracks and flip their listing status.
   Activating a track is how listings start before payments go live
   (the operator checks rights consent and, later, payment). This is a
   content-listing switch only — it never touches the owner's account,
   in line with the no-freeze policy. */
app.get('/api/admin/tracks', authRequired, adminRequired, async (_req, res) => {
  const { rows } = await pool.query(
    TRACK_SELECT + ' ORDER BY tr.created_at DESC LIMIT 100'
  );
  res.json({ tracks: rows.map(trackJson), listing: TRACK_LISTING });
});

app.post('/api/admin/tracks/:id/status', authRequired, adminRequired, async (req, res) => {
  const { status } = req.body || {};
  if (!['active', 'hidden', 'pending_payment'].includes(status)) {
    return res.status(400).json({ error: 'status must be active, hidden or pending_payment' });
  }
  const { rowCount } = await pool.query(
    'UPDATE tracks SET status = $1 WHERE id = $2',
    [status, req.params.id]
  );
  if (!rowCount) return res.status(404).json({ error: 'track not found' });
  const { rows } = await pool.query(TRACK_SELECT + ' WHERE tr.id = $1', [req.params.id]);
  res.json({ track: trackJson(rows[0]) });
});

/* ------------------------------- moderation ------------------------------- */
/* Graduated moderation ONLY: report -> warning -> hide single post
   (illegal content only). There is no account suspension anywhere. */

app.post('/api/reports', authRequired, async (req, res) => {
  const { postId, reason } = req.body || {};
  if (!postId || !reason) return res.status(400).json({ error: 'postId and reason required' });
  const { rows } = await pool.query('SELECT id FROM posts WHERE id = $1', [postId]);
  if (!rows[0]) return res.status(404).json({ error: 'post not found' });
  const { rows: r } = await pool.query(
    'INSERT INTO reports (post_id, reporter_id, reason) VALUES ($1, $2, $3) RETURNING id, status',
    [postId, req.user.id, String(reason).slice(0, 300)]
  );
  res.status(201).json({ report: r[0] });
});

app.get('/api/me/warnings', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, post_id, message, created_at FROM warnings WHERE user_id = $1 ORDER BY created_at DESC',
    [req.user.id]
  );
  res.json({ warnings: rows });
});

app.get('/api/admin/reports', authRequired, adminRequired, async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT r.id, r.reason, r.status, r.created_at, r.post_id,
            p.body AS post_body, p.hidden AS post_hidden,
            u.username AS author_username, u.display_name AS author_name
     FROM reports r JOIN posts p ON p.id = r.post_id JOIN users u ON u.id = p.user_id
     WHERE r.status = 'pending' ORDER BY r.created_at ASC LIMIT 100`
  );
  res.json({ reports: rows });
});

// Step 2 of moderation: warn the author. The account stays fully active.
app.post('/api/admin/warn', authRequired, adminRequired, async (req, res) => {
  const { reportId, message } = req.body || {};
  const { rows } = await pool.query(
    `SELECT r.id, r.post_id, p.user_id FROM reports r JOIN posts p ON p.id = r.post_id WHERE r.id = $1`,
    [reportId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query(
    'INSERT INTO warnings (user_id, post_id, message, issued_by) VALUES ($1, $2, $3, $4)',
    [rows[0].user_id, rows[0].post_id, String(message || 'コミュニティルールへの配慮をお願いします。').slice(0, 500), req.user.id]
  );
  await pool.query("UPDATE reports SET status = 'warned' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

// Step 3: hide ONE post, and only when it is illegal content.
// The reason category is enforced server-side.
app.post('/api/admin/hide-post', authRequired, adminRequired, async (req, res) => {
  const { reportId, reason } = req.body || {};
  if (!reason || !String(reason).startsWith('illegal:')) {
    return res.status(400).json({
      error: 'posts may only be hidden as illegal content; reason must start with "illegal:"',
    });
  }
  const { rows } = await pool.query('SELECT post_id FROM reports WHERE id = $1', [reportId]);
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query('UPDATE posts SET hidden = TRUE, hidden_reason = $1 WHERE id = $2', [String(reason), rows[0].post_id]);
  await pool.query("UPDATE reports SET status = 'hidden' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

app.post('/api/admin/dismiss-report', authRequired, adminRequired, async (req, res) => {
  const { reportId } = req.body || {};
  await pool.query("UPDATE reports SET status = 'dismissed' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

/* ---------------------------- live streaming ------------------------------
   One broadcaster streams camera + microphone from their browser;
   viewers watch in near-real time. WebRTC carries the media
   peer-to-peer (host -> each viewer, a small mesh), exactly like the
   voice calls: this server only keeps the catalogue rows, relays the
   signaling over the existing WebSocket and counts viewers. There is
   deliberately no TURN server (same trade-off as calls, stated in the
   UI), so strict NATs may fail to connect. Moderation is the Loop
   rule, unchanged: report -> warning -> hide the single stream
   (illegal content only). Accounts are never frozen. The in-memory
   room state and the signaling handlers live with the WebSocket code
   below (liveRooms / endLiveStream / broadcastLiveUpdate). */

const LIVE_TITLE_MAX = 100;

app.post('/api/live', authRequired, async (req, res) => {
  const title = String((req.body || {}).title || '').trim().slice(0, LIVE_TITLE_MAX);
  if (!title) return res.status(400).json({ error: 'title required' });
  // One live stream per user: starting a new one ends the previous.
  const { rows: prev } = await pool.query(
    "SELECT id FROM live_streams WHERE user_id = $1 AND status = 'live'", [req.user.id]
  );
  for (const p of prev) await endLiveStream(p.id, 'replaced');
  const { rows } = await pool.query(
    'INSERT INTO live_streams (user_id, title) VALUES ($1, $2) RETURNING *',
    [req.user.id, title]
  );
  liveRooms.set(rows[0].id, { hostId: req.user.id, viewers: new Map() });
  broadcastLiveUpdate();
  res.status(201).json({ stream: liveStreamJson(rows[0]) });
});

app.get('/api/live', authOptional, async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT s.*, u.username AS host_username, u.display_name AS host_name,
            u.is_official AS host_official, u.is_celebrity AS host_celebrity
     FROM live_streams s JOIN users u ON u.id = s.user_id
     WHERE s.status = 'live' AND s.hidden = FALSE
     ORDER BY s.created_at DESC LIMIT 100`
  );
  res.json({ streams: rows.map(liveStreamJson) });
});

app.get('/api/live/:id', authOptional, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT s.*, u.username AS host_username, u.display_name AS host_name,
            u.is_official AS host_official, u.is_celebrity AS host_celebrity
     FROM live_streams s JOIN users u ON u.id = s.user_id WHERE s.id = $1`,
    [Number(req.params.id)]
  );
  const s = rows[0];
  if (!s) return res.status(404).json({ error: 'stream not found' });
  const mine = req.user && req.user.id === s.user_id;
  const admin = req.user && req.user.is_admin;
  if (s.hidden && !mine && !admin) return res.status(404).json({ error: 'stream not found' });
  res.json({ stream: liveStreamJson(s) });
});

app.post('/api/live/:id/end', authRequired, async (req, res) => {
  const id = Number(req.params.id);
  const { rows } = await pool.query('SELECT * FROM live_streams WHERE id = $1', [id]);
  const s = rows[0];
  if (!s) return res.status(404).json({ error: 'stream not found' });
  if (s.user_id !== req.user.id && !req.user.is_admin) {
    return res.status(403).json({ error: 'only the host can end this stream' });
  }
  if (s.status === 'live') await endLiveStream(id, 'ended');
  res.json({ ok: true });
});

/* Report a stream: same graduated flow as post reports, stored in
   live_reports (reports.post_id must reference a post). */
app.post('/api/live/:id/report', authRequired, async (req, res) => {
  const { reason } = req.body || {};
  if (!reason) return res.status(400).json({ error: 'reason required' });
  const { rows } = await pool.query('SELECT id FROM live_streams WHERE id = $1', [Number(req.params.id)]);
  if (!rows[0]) return res.status(404).json({ error: 'stream not found' });
  const { rows: r } = await pool.query(
    'INSERT INTO live_reports (stream_id, reporter_id, reason) VALUES ($1, $2, $3) RETURNING id, status',
    [Number(req.params.id), req.user.id, String(reason).slice(0, 300)]
  );
  res.status(201).json({ report: r[0] });
});

app.get('/api/admin/live-reports', authRequired, adminRequired, async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT r.id, r.reason, r.status, r.created_at, r.stream_id,
            s.title AS stream_title, s.hidden AS stream_hidden, s.status AS stream_status,
            u.username AS host_username, u.display_name AS host_name
     FROM live_reports r JOIN live_streams s ON s.id = r.stream_id JOIN users u ON u.id = s.user_id
     WHERE r.status = 'pending' ORDER BY r.created_at ASC LIMIT 100`
  );
  res.json({ reports: rows });
});

// Warn the host of a reported stream. The account stays fully active.
app.post('/api/admin/warn-stream', authRequired, adminRequired, async (req, res) => {
  const { reportId, message } = req.body || {};
  const { rows } = await pool.query(
    'SELECT r.id, s.user_id FROM live_reports r JOIN live_streams s ON s.id = r.stream_id WHERE r.id = $1',
    [reportId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query(
    'INSERT INTO warnings (user_id, post_id, message, issued_by) VALUES ($1, NULL, $2, $3)',
    [rows[0].user_id, String(message || 'コミュニティルールへの配慮をお願いします。').slice(0, 500), req.user.id]
  );
  await pool.query("UPDATE live_reports SET status = 'warned' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

// Hide ONE stream, and only when it is illegal content (same rule and
// same server-side reason check as hide-post). Hiding also ends it.
app.post('/api/admin/hide-stream', authRequired, adminRequired, async (req, res) => {
  const { reportId, reason } = req.body || {};
  if (!reason || !String(reason).startsWith('illegal:')) {
    return res.status(400).json({
      error: 'streams may only be hidden as illegal content; reason must start with "illegal:"',
    });
  }
  const { rows } = await pool.query('SELECT stream_id FROM live_reports WHERE id = $1', [reportId]);
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query(
    'UPDATE live_streams SET hidden = TRUE, hidden_reason = $1 WHERE id = $2',
    [String(reason), rows[0].stream_id]
  );
  await endLiveStream(rows[0].stream_id, 'hidden');
  await pool.query("UPDATE live_reports SET status = 'hidden' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

app.post('/api/admin/dismiss-stream-report', authRequired, adminRequired, async (req, res) => {
  const { reportId } = req.body || {};
  await pool.query("UPDATE live_reports SET status = 'dismissed' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

/* --------------------- voice calls (WebRTC signaling) -------------------- */
/* ------------------------- direct chat (1-to-1) -------------------------
   LINE-style direct messages between friends (mutual follows), free of
   charge. Sending is refused server-side unless the two users are
   friends (areFriends is defined with the call signaling below and is
   hoisted). A sent message is pushed to the recipient over the existing
   WebSocket as { type: 'chat', message } when they are online
   (sendToUser is likewise hoisted), and is always readable afterwards
   through the REST history. Opening a conversation marks the partner's
   messages as read and notifies the partner with { type: 'chat-read' }
   so their client can show the read receipt. Chat content is never
   inspected; the no-freeze policy applies as everywhere else. */

const CHAT_BODY_MAX = 2000;
const CHAT_HISTORY_LIMIT = 200;

function chatMessageJson(row) {
  return {
    id: row.id,
    sender_id: row.sender_id,
    recipient_id: row.recipient_id,
    body: row.body,
    created_at: row.created_at,
    read_at: row.read_at,
  };
}

/* Mark everything `partnerId` sent to `meId` as read; returns the count. */
async function markChatRead(meId, partnerId) {
  const { rowCount } = await pool.query(
    `UPDATE messages SET read_at = now()
     WHERE sender_id = $1 AND recipient_id = $2 AND read_at IS NULL`,
    [partnerId, meId]
  );
  return rowCount;
}

/* Conversation list: one row per partner with the latest message and the
   unread count, newest first — plus the full friends list (mutual
   follows) so the client can offer "start a chat" for friends who have
   no conversation yet. */
app.get('/api/chats', authRequired, async (req, res) => {
  const meId = req.user.id;
  const { rows } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.is_official, u.is_celebrity,
            lm.body AS last_body, lm.created_at AS last_at,
            lm.sender_id AS last_sender_id, lm.read_at AS last_read_at,
            (SELECT COUNT(*)::int FROM messages
              WHERE sender_id = u.id AND recipient_id = $1
                AND read_at IS NULL) AS unread
     FROM (
       SELECT CASE WHEN sender_id = $1 THEN recipient_id ELSE sender_id END AS partner_id
       FROM messages
       WHERE sender_id = $1 OR recipient_id = $1
       GROUP BY partner_id
     ) p
     JOIN users u ON u.id = p.partner_id
     JOIN LATERAL (
       SELECT body, created_at, sender_id, read_at FROM messages
       WHERE (sender_id = $1 AND recipient_id = p.partner_id)
          OR (sender_id = p.partner_id AND recipient_id = $1)
       ORDER BY id DESC LIMIT 1
     ) lm ON TRUE
     ORDER BY lm.created_at DESC, u.id`,
    [meId]
  );
  const { rows: friends } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.is_official, u.is_celebrity
     FROM follows f1
     JOIN follows f2
       ON f2.follower_id = f1.followee_id AND f2.followee_id = f1.follower_id
     JOIN users u ON u.id = f1.followee_id
     WHERE f1.follower_id = $1
     ORDER BY u.display_name, u.id`,
    [meId]
  );
  /* The header badge covers group chats too: unread group messages are
     messages in my groups newer than my per-group read marker that I
     did not send myself. */
  const { rows: gUnread } = await pool.query(
    `SELECT COUNT(*)::int AS n
     FROM chat_group_members m
     JOIN group_messages gm ON gm.group_id = m.group_id
       AND gm.id > m.last_read_message_id AND gm.sender_id <> $1
     WHERE m.user_id = $1`,
    [meId]
  );
  const totalUnread = rows.reduce((n, r) => n + (r.unread || 0), 0)
    + (gUnread[0] ? gUnread[0].n : 0);
  res.json({ conversations: rows, friends, total_unread: totalUnread });
});

/* History with one partner. Opening the conversation marks the
   partner's messages as read (and tells the partner over WS). */
app.get('/api/chats/:userId', authRequired, async (req, res) => {
  const meId = req.user.id;
  const partnerId = Number(req.params.userId);
  if (!Number.isInteger(partnerId) || partnerId <= 0 || partnerId === meId) {
    return res.status(400).json({ error: 'invalid user' });
  }
  const { rows: users } = await pool.query(
    'SELECT id, username, display_name, is_official, is_celebrity FROM users WHERE id = $1',
    [partnerId]
  );
  if (!users.length) return res.status(404).json({ error: 'user not found' });
  const friend = await areFriends(meId, partnerId);
  const marked = await markChatRead(meId, partnerId);
  if (marked > 0) sendToUser(partnerId, { type: 'chat-read', by: meId });
  const { rows } = await pool.query(
    `SELECT id, sender_id, recipient_id, body, created_at, read_at
     FROM messages
     WHERE (sender_id = $1 AND recipient_id = $2)
        OR (sender_id = $2 AND recipient_id = $1)
     ORDER BY id DESC LIMIT ${CHAT_HISTORY_LIMIT}`,
    [meId, partnerId]
  );
  res.json({
    partner: { ...users[0], is_friend: friend },
    messages: rows.reverse().map(chatMessageJson),
  });
});

/* Mark the partner's messages as read without fetching the history
   (used when a message arrives over WS while the conversation is open). */
app.post('/api/chats/:userId/read', authRequired, async (req, res) => {
  const meId = req.user.id;
  const partnerId = Number(req.params.userId);
  if (!Number.isInteger(partnerId) || partnerId <= 0 || partnerId === meId) {
    return res.status(400).json({ error: 'invalid user' });
  }
  const marked = await markChatRead(meId, partnerId);
  if (marked > 0) sendToUser(partnerId, { type: 'chat-read', by: meId });
  res.json({ ok: true, marked });
});

/* Send a message. Friends only — refused server-side otherwise. */
app.post('/api/chats/:userId', authRequired, async (req, res) => {
  const meId = req.user.id;
  const partnerId = Number(req.params.userId);
  if (!Number.isInteger(partnerId) || partnerId <= 0 || partnerId === meId) {
    return res.status(400).json({ error: 'invalid user' });
  }
  const body = String((req.body && req.body.body) || '').trim();
  if (!body) return res.status(400).json({ error: 'empty message' });
  if (body.length > CHAT_BODY_MAX) {
    return res.status(400).json({ error: 'message too long' });
  }
  const { rows: users } = await pool.query(
    'SELECT id FROM users WHERE id = $1', [partnerId]
  );
  if (!users.length) return res.status(404).json({ error: 'user not found' });
  if (!(await areFriends(meId, partnerId))) {
    return res.status(403).json({ error: 'chat_friends_only' });
  }
  const { rows } = await pool.query(
    `INSERT INTO messages (sender_id, recipient_id, body)
     VALUES ($1, $2, $3)
     RETURNING id, sender_id, recipient_id, body, created_at, read_at`,
    [meId, partnerId, body]
  );
  const message = chatMessageJson(rows[0]);
  sendToUser(partnerId, {
    type: 'chat',
    message,
    from: meId,
    fromName: req.user.display_name,
    fromUsername: req.user.username,
  });
  res.status(201).json({ message });
});

/* --------------------------- group chat --------------------------------
   Multi-member conversations between friends, free of charge — the
   natural extension of the 1-to-1 chat above. The owner creates a
   group and invites friends (mutual follows); any member may invite
   their own friends, only the owner can remove a member, and anyone
   may leave (ownership passes to the longest-standing member, and an
   emptied group deletes itself). Sending is members-only, enforced
   server-side on every request. New messages are pushed to online
   members over the same WebSocket as { type: 'group-chat' } and are
   always readable afterwards through the REST history. Read state is
   per member (last_read_message_id), which also yields the "read by
   N" count shown to the sender. Moderation follows the house rule:
   report -> warning -> hide the single message, and only for illegal
   content. There is no account-freeze path here, as everywhere else. */

const GROUP_NAME_MAX = 50;
const GROUP_MEMBER_MAX = 100; // incl. the owner; a sane small-group cap
const GROUP_HISTORY_LIMIT = 200;

function groupMessageJson(row) {
  return {
    id: row.id,
    group_id: row.group_id,
    sender_id: row.sender_id,
    sender_name: row.sender_name,
    sender_username: row.sender_username,
    sender_official: !!row.sender_official,
    sender_celebrity: !!row.sender_celebrity,
    /* A hidden (illegal) message keeps its slot but not its body. */
    body: row.hidden ? '' : row.body,
    hidden: !!row.hidden,
    read_count: row.read_count || 0,
    created_at: row.created_at,
  };
}

const GROUP_MSG_SELECT = `
  SELECT gm.id, gm.group_id, gm.sender_id, gm.body, gm.hidden, gm.created_at,
         u.display_name AS sender_name, u.username AS sender_username,
         u.is_official AS sender_official, u.is_celebrity AS sender_celebrity,
         (SELECT COUNT(*)::int FROM chat_group_members cm
           WHERE cm.group_id = gm.group_id AND cm.user_id <> gm.sender_id
             AND cm.last_read_message_id >= gm.id) AS read_count
  FROM group_messages gm JOIN users u ON u.id = gm.sender_id`;

/* Membership row for (me, group) or null. Every group endpoint starts
   here: non-members see nothing but a 404. */
async function groupMembership(meId, groupId) {
  if (!Number.isInteger(groupId) || groupId <= 0) return null;
  const { rows } = await pool.query(
    `SELECT m.group_id, m.user_id, m.last_read_message_id,
            g.name, g.owner_id, g.created_at
     FROM chat_group_members m JOIN chat_groups g ON g.id = m.group_id
     WHERE m.group_id = $1 AND m.user_id = $2`,
    [groupId, meId]
  );
  return rows[0] || null;
}

async function groupMemberIds(groupId) {
  const { rows } = await pool.query(
    'SELECT user_id FROM chat_group_members WHERE group_id = $1', [groupId]
  );
  return rows.map(r => r.user_id);
}

/* Push a lightweight refresh hint to every online member (used after
   membership changes, renames and message hides). */
async function pushGroupUpdate(groupId, exceptUserId) {
  const ids = await groupMemberIds(groupId);
  for (const uid of ids) {
    if (uid !== exceptUserId) sendToUser(uid, { type: 'group-update', groupId });
  }
}

/* Advance my read marker to the newest message in the group; returns
   how many messages were newly marked (0 when already up to date). */
async function markGroupRead(meId, groupId) {
  const { rows } = await pool.query(
    `UPDATE chat_group_members m
     SET last_read_message_id = GREATEST(
       m.last_read_message_id,
       COALESCE((SELECT MAX(id) FROM group_messages WHERE group_id = $1), 0))
     WHERE m.group_id = $1 AND m.user_id = $2
     RETURNING last_read_message_id`,
    [groupId, meId]
  );
  return rows.length;
}

/* Tell the other members I have read up to the newest message, so a
   sender's client can refresh its "read by N" counts. Deliberately a
   separate, quieter signal than group-update: receiving it never
   makes a client push anything back, so reads cannot ping-pong. */
async function pushGroupRead(groupId, readerId) {
  const ids = await groupMemberIds(groupId);
  for (const uid of ids) {
    if (uid !== readerId) sendToUser(uid, { type: 'group-read', groupId, by: readerId });
  }
}

/* My groups: one row per group with the latest message, the unread
   count and the member count, most recently active first. */
app.get('/api/groups', authRequired, async (req, res) => {
  const meId = req.user.id;
  const { rows } = await pool.query(
    `SELECT g.id, g.name, g.owner_id, g.created_at,
            (SELECT COUNT(*)::int FROM chat_group_members
              WHERE group_id = g.id) AS member_count,
            lm.body AS last_body, lm.hidden AS last_hidden,
            lm.created_at AS last_at, lm.sender_id AS last_sender_id,
            lu.display_name AS last_sender_name,
            (SELECT COUNT(*)::int FROM group_messages
              WHERE group_id = g.id AND id > m.last_read_message_id
                AND sender_id <> $1) AS unread
     FROM chat_group_members m
     JOIN chat_groups g ON g.id = m.group_id
     LEFT JOIN LATERAL (
       SELECT body, hidden, created_at, sender_id FROM group_messages
       WHERE group_id = g.id ORDER BY id DESC LIMIT 1
     ) lm ON TRUE
     LEFT JOIN users lu ON lu.id = lm.sender_id
     WHERE m.user_id = $1
     ORDER BY lm.created_at DESC NULLS LAST, g.id DESC`,
    [meId]
  );
  res.json({
    groups: rows.map(r => ({
      id: r.id,
      name: r.name,
      owner_id: r.owner_id,
      is_owner: r.owner_id === meId,
      member_count: r.member_count,
      last_body: r.last_hidden ? '' : (r.last_body || ''),
      last_hidden: !!r.last_hidden,
      last_at: r.last_at,
      last_sender_id: r.last_sender_id,
      last_sender_name: r.last_sender_name,
      unread: r.unread || 0,
      created_at: r.created_at,
    })),
  });
});

/* Create a group. The owner invites friends (mutual follows) only —
   the same server-side rule as opening a 1-to-1 chat. */
app.post('/api/groups', authRequired, async (req, res) => {
  const meId = req.user.id;
  const name = String((req.body && req.body.name) || '').trim();
  if (!name) return res.status(400).json({ error: 'group name required' });
  if (name.length > GROUP_NAME_MAX) {
    return res.status(400).json({ error: 'group name too long' });
  }
  const rawIds = Array.isArray(req.body && req.body.memberIds) ? req.body.memberIds : [];
  const memberIds = [...new Set(rawIds.map(Number))]
    .filter(id => Number.isInteger(id) && id > 0 && id !== meId);
  if (!memberIds.length) {
    return res.status(400).json({ error: 'group_needs_members' });
  }
  if (memberIds.length + 1 > GROUP_MEMBER_MAX) {
    return res.status(400).json({ error: 'group_member_limit' });
  }
  for (const uid of memberIds) {
    const { rows } = await pool.query('SELECT id FROM users WHERE id = $1', [uid]);
    if (!rows.length) return res.status(404).json({ error: 'user not found' });
    if (!(await areFriends(meId, uid))) {
      return res.status(403).json({ error: 'chat_friends_only' });
    }
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'INSERT INTO chat_groups (name, owner_id) VALUES ($1, $2) RETURNING id, name, owner_id, created_at',
      [name, meId]
    );
    const group = rows[0];
    await client.query(
      'INSERT INTO chat_group_members (group_id, user_id) VALUES ($1, $2)',
      [group.id, meId]
    );
    for (const uid of memberIds) {
      await client.query(
        'INSERT INTO chat_group_members (group_id, user_id) VALUES ($1, $2)',
        [group.id, uid]
      );
    }
    await client.query('COMMIT');
    pushGroupUpdate(group.id, meId);
    res.status(201).json({ group: { ...group, member_count: memberIds.length + 1 } });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/* Group detail: info, member list and history. Opening the group
   marks everything as read by me (and tells the other members over WS
   so their "read by N" counts can refresh). */
app.get('/api/groups/:id', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  await markGroupRead(meId, groupId);
  const { rows: members } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.is_official, u.is_celebrity,
            m.joined_at
     FROM chat_group_members m JOIN users u ON u.id = m.user_id
     WHERE m.group_id = $1
     ORDER BY m.joined_at ASC, u.id ASC`,
    [groupId]
  );
  const { rows } = await pool.query(
    `${GROUP_MSG_SELECT} WHERE gm.group_id = $1 ORDER BY gm.id DESC LIMIT ${GROUP_HISTORY_LIMIT}`,
    [groupId]
  );
  pushGroupRead(groupId, meId);
  res.json({
    group: {
      id: groupId,
      name: membership.name,
      owner_id: membership.owner_id,
      is_owner: membership.owner_id === meId,
      created_at: membership.created_at,
      member_count: members.length,
    },
    members,
    messages: rows.reverse().map(groupMessageJson),
  });
});

/* Send a message to a group I belong to. Pushed live to every other
   online member; the sender gets the stored row in the response. */
app.post('/api/groups/:id/messages', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  const body = String((req.body && req.body.body) || '').trim();
  if (!body) return res.status(400).json({ error: 'empty message' });
  if (body.length > CHAT_BODY_MAX) {
    return res.status(400).json({ error: 'message too long' });
  }
  const { rows } = await pool.query(
    `INSERT INTO group_messages (group_id, sender_id, body)
     VALUES ($1, $2, $3) RETURNING id`,
    [groupId, meId, body]
  );
  const { rows: full } = await pool.query(
    `${GROUP_MSG_SELECT} WHERE gm.id = $1`, [rows[0].id]
  );
  const message = groupMessageJson(full[0]);
  await markGroupRead(meId, groupId);
  const memberIds = await groupMemberIds(groupId);
  for (const uid of memberIds) {
    if (uid === meId) continue;
    sendToUser(uid, {
      type: 'group-chat',
      group: { id: groupId, name: membership.name },
      message,
      fromName: req.user.display_name,
    });
  }
  res.status(201).json({ message });
});

/* Mark the group as read without fetching the history (used when a
   message arrives over WS while the group is open). */
app.post('/api/groups/:id/read', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  await markGroupRead(meId, groupId);
  pushGroupRead(groupId, meId);
  res.json({ ok: true });
});

/* Rename — owner only. */
app.patch('/api/groups/:id', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  if (membership.owner_id !== meId) {
    return res.status(403).json({ error: 'group_owner_only' });
  }
  const name = String((req.body && req.body.name) || '').trim();
  if (!name) return res.status(400).json({ error: 'group name required' });
  if (name.length > GROUP_NAME_MAX) {
    return res.status(400).json({ error: 'group name too long' });
  }
  await pool.query('UPDATE chat_groups SET name = $1 WHERE id = $2', [name, groupId]);
  pushGroupUpdate(groupId, meId);
  res.json({ ok: true, name });
});

/* Add a member: any current member may invite their own friends. */
app.post('/api/groups/:id/members', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  const userId = Number(req.body && req.body.userId);
  if (!Number.isInteger(userId) || userId <= 0 || userId === meId) {
    return res.status(400).json({ error: 'invalid user' });
  }
  const { rows: users } = await pool.query('SELECT id FROM users WHERE id = $1', [userId]);
  if (!users.length) return res.status(404).json({ error: 'user not found' });
  if (!(await areFriends(meId, userId))) {
    return res.status(403).json({ error: 'chat_friends_only' });
  }
  const { rows: count } = await pool.query(
    'SELECT COUNT(*)::int AS n FROM chat_group_members WHERE group_id = $1', [groupId]
  );
  if (count[0].n >= GROUP_MEMBER_MAX) {
    return res.status(400).json({ error: 'group_member_limit' });
  }
  await pool.query(
    `INSERT INTO chat_group_members (group_id, user_id) VALUES ($1, $2)
     ON CONFLICT (group_id, user_id) DO NOTHING`,
    [groupId, userId]
  );
  pushGroupUpdate(groupId, meId);
  res.json({ ok: true });
});

/* Remove a member — owner only, and the owner cannot be removed here
   (the owner leaves via /leave, which hands ownership over). */
app.delete('/api/groups/:id/members/:userId', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  if (membership.owner_id !== meId) {
    return res.status(403).json({ error: 'group_owner_only' });
  }
  const userId = Number(req.params.userId);
  if (!Number.isInteger(userId) || userId <= 0 || userId === membership.owner_id) {
    return res.status(400).json({ error: 'invalid user' });
  }
  const { rowCount } = await pool.query(
    'DELETE FROM chat_group_members WHERE group_id = $1 AND user_id = $2',
    [groupId, userId]
  );
  if (!rowCount) return res.status(404).json({ error: 'member not found' });
  sendToUser(userId, { type: 'group-update', groupId });
  pushGroupUpdate(groupId, meId);
  res.json({ ok: true });
});

/* Leave a group. If the owner leaves, ownership passes to the
   longest-standing remaining member; the last member out deletes the
   group (and, by cascade, its messages). */
app.post('/api/groups/:id/leave', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  const wasOwner = membership.owner_id === meId;
  await pool.query(
    'DELETE FROM chat_group_members WHERE group_id = $1 AND user_id = $2',
    [groupId, meId]
  );
  const { rows: rest } = await pool.query(
    `SELECT user_id FROM chat_group_members WHERE group_id = $1
     ORDER BY joined_at ASC, user_id ASC`,
    [groupId]
  );
  if (!rest.length) {
    await pool.query('DELETE FROM chat_groups WHERE id = $1', [groupId]);
  } else if (wasOwner) {
    await pool.query(
      'UPDATE chat_groups SET owner_id = $1 WHERE id = $2',
      [rest[0].user_id, groupId]
    );
    pushGroupUpdate(groupId, meId);
  }
  res.json({ ok: true });
});

/* Report one group message: same graduated flow as post and stream
   reports, stored in group_message_reports. Members only, and never
   against your own message. */
app.post('/api/groups/:id/messages/:messageId/report', authRequired, async (req, res) => {
  const meId = req.user.id;
  const groupId = Number(req.params.id);
  const messageId = Number(req.params.messageId);
  const membership = await groupMembership(meId, groupId);
  if (!membership) return res.status(404).json({ error: 'group not found' });
  const { reason } = req.body || {};
  if (!reason) return res.status(400).json({ error: 'reason required' });
  const { rows } = await pool.query(
    'SELECT id, sender_id FROM group_messages WHERE id = $1 AND group_id = $2',
    [messageId, groupId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'message not found' });
  if (rows[0].sender_id === meId) {
    return res.status(400).json({ error: 'cannot report your own message' });
  }
  const { rows: r } = await pool.query(
    'INSERT INTO group_message_reports (message_id, reporter_id, reason) VALUES ($1, $2, $3) RETURNING id, status',
    [messageId, meId, String(reason).slice(0, 300)]
  );
  res.status(201).json({ report: r[0] });
});

app.get('/api/admin/group-reports', authRequired, adminRequired, async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT r.id, r.reason, r.status, r.created_at, r.message_id,
            gm.body AS message_body, gm.hidden AS message_hidden,
            g.id AS group_id, g.name AS group_name,
            u.username AS sender_username, u.display_name AS sender_name
     FROM group_message_reports r
     JOIN group_messages gm ON gm.id = r.message_id
     JOIN chat_groups g ON g.id = gm.group_id
     JOIN users u ON u.id = gm.sender_id
     WHERE r.status = 'pending' ORDER BY r.created_at ASC LIMIT 100`
  );
  res.json({ reports: rows });
});

// Warn the sender of a reported group message. The account stays
// fully active — warnings are the whole of the first step.
app.post('/api/admin/warn-group-message', authRequired, adminRequired, async (req, res) => {
  const { reportId, message } = req.body || {};
  const { rows } = await pool.query(
    `SELECT r.id, gm.sender_id FROM group_message_reports r
     JOIN group_messages gm ON gm.id = r.message_id WHERE r.id = $1`,
    [reportId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query(
    'INSERT INTO warnings (user_id, post_id, message, issued_by) VALUES ($1, NULL, $2, $3)',
    [rows[0].sender_id, String(message || 'コミュニティルールへの配慮をお願いします。').slice(0, 500), req.user.id]
  );
  await pool.query("UPDATE group_message_reports SET status = 'warned' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

// Hide ONE group message, and only when it is illegal content (same
// server-side reason check as hide-post / hide-stream).
app.post('/api/admin/hide-group-message', authRequired, adminRequired, async (req, res) => {
  const { reportId, reason } = req.body || {};
  if (!reason || !String(reason).startsWith('illegal:')) {
    return res.status(400).json({
      error: 'messages may only be hidden as illegal content; reason must start with "illegal:"',
    });
  }
  const { rows } = await pool.query(
    'SELECT message_id FROM group_message_reports WHERE id = $1', [reportId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'report not found' });
  await pool.query(
    'UPDATE group_messages SET hidden = TRUE, hidden_reason = $1 WHERE id = $2',
    [String(reason), rows[0].message_id]
  );
  await pool.query("UPDATE group_message_reports SET status = 'hidden' WHERE id = $1", [reportId]);
  const { rows: g } = await pool.query(
    'SELECT group_id FROM group_messages WHERE id = $1', [rows[0].message_id]
  );
  if (g[0]) pushGroupUpdate(g[0].group_id, req.user.id);
  res.json({ ok: true });
});

app.post('/api/admin/dismiss-group-report', authRequired, adminRequired, async (req, res) => {
  const { reportId } = req.body || {};
  await pool.query("UPDATE group_message_reports SET status = 'dismissed' WHERE id = $1", [reportId]);
  res.json({ ok: true });
});

/* Free 1-to-1 voice calls between friends. "Friends" means a mutual
   follow: each user follows the other. The server enforces this at
   signaling time — a call offer between non-friends is refused before
   it reaches the other side, and ICE is only relayed inside a call
   session this server has accepted. Calls are capped at 10 minutes:
   once the answer is relayed, a server-side timer sends a time-limit
   call-end to both sides (clients also run their own timers).
   This server only relays the signaling messages (offer / answer /
   ICE) over WebSocket; the audio itself flows peer-to-peer. A public
   STUN server is used and there is deliberately no TURN server, so
   calls may not connect behind strict NATs (the UI states this). */

// Per-call time limit: 10 minutes. CALL_MAX_MS overrides it (used by
// local tests so the limit can be exercised in seconds).
const CALL_MAX_MS = Number(process.env.CALL_MAX_MS) > 0
  ? Number(process.env.CALL_MAX_MS)
  : 10 * 60 * 1000;

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const onlineUsers = new Map(); // userId -> Set<ws>
// pairKey -> { caller, callee, state: 'ringing' | 'connected', timer }
const callSessions = new Map();

function wsSend(ws, obj) {
  if (ws.readyState === 1) ws.send(JSON.stringify(obj));
}
function sendToUser(userId, obj) {
  const set = onlineUsers.get(userId);
  if (!set) return false;
  for (const ws of set) wsSend(ws, obj);
  return true;
}
function broadcastPresence() {
  const list = [...onlineUsers.keys()];
  for (const set of onlineUsers.values()) {
    for (const ws of set) wsSend(ws, { type: 'presence', online: list });
  }
}

/* Friends = mutual follows (each follows the other). */
async function areFriends(a, b) {
  const { rows } = await pool.query(
    `SELECT EXISTS(SELECT 1 FROM follows WHERE follower_id = $1 AND followee_id = $2) AS ab,
            EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = $1) AS ba`,
    [a, b]
  );
  return !!(rows[0] && rows[0].ab && rows[0].ba);
}

function callPairKey(a, b) { return a < b ? a + ':' + b : b + ':' + a; }

function clearCallSession(a, b) {
  const key = callPairKey(a, b);
  const s = callSessions.get(key);
  if (s && s.timer) clearTimeout(s.timer);
  callSessions.delete(key);
}

function startCallLimitTimer(session) {
  session.timer = setTimeout(() => {
    callSessions.delete(callPairKey(session.caller, session.callee));
    sendToUser(session.caller, { type: 'call-end', reason: 'time-limit', from: session.callee });
    sendToUser(session.callee, { type: 'call-end', reason: 'time-limit', from: session.caller });
  }, CALL_MAX_MS);
  if (session.timer.unref) session.timer.unref();
}

/* --------------------- live streaming room state ------------------------
   streamId -> { hostId, viewers: Map<viewerId, true> }. The host is
   not a "viewer"; every viewer holds one WebRTC peer connection
   directly with the host (a small mesh), so the practical audience is
   small groups — the honest minimal configuration without an SFU.
   Viewer counts are kept here and mirrored into live_streams only as
   the peak. */
const liveRooms = new Map();

function liveViewerCount(streamId) {
  const room = liveRooms.get(streamId);
  return room ? room.viewers.size : 0;
}

function liveStreamJson(row) {
  return {
    id: row.id,
    user_id: row.user_id,
    title: row.title,
    status: row.status,
    hidden: !!row.hidden,
    peak_viewers: row.peak_viewers || 0,
    viewer_count: row.status === 'live' ? liveViewerCount(row.id) : 0,
    created_at: row.created_at,
    ended_at: row.ended_at,
    host_username: row.host_username,
    host_name: row.host_name,
    host_official: !!row.host_official,
    host_celebrity: !!row.host_celebrity,
  };
}

/* Tell every online client that the live catalogue changed, so open
   live lists / "live now" strips can refresh themselves. */
function broadcastLiveUpdate() {
  for (const set of onlineUsers.values()) {
    for (const ws of set) wsSend(ws, { type: 'live-update' });
  }
}

function sendLiveViewerCount(streamId) {
  const room = liveRooms.get(streamId);
  if (!room) return;
  const count = room.viewers.size;
  const msg = { type: 'live-viewer-count', streamId, viewerCount: count };
  sendToUser(room.hostId, msg);
  for (const vid of room.viewers.keys()) sendToUser(vid, msg);
  if (count > 0) {
    pool.query(
      'UPDATE live_streams SET peak_viewers = GREATEST(peak_viewers, $1) WHERE id = $2',
      [count, streamId]
    ).catch(() => {});
  }
}

/* End a stream: flip the row, drop the room, tell the room members and
   refresh everyone's live list. Safe to call on an already-ended
   stream. `reason` is 'ended' | 'replaced' | 'hidden' | 'host-offline'. */
async function endLiveStream(streamId, reason) {
  const room = liveRooms.get(streamId);
  liveRooms.delete(streamId);
  try {
    await pool.query(
      "UPDATE live_streams SET status = 'ended', ended_at = now() WHERE id = $1 AND status = 'live'",
      [streamId]
    );
  } catch (_e) { /* the room is gone either way */ }
  if (room) {
    const msg = { type: 'live-ended', streamId, reason };
    sendToUser(room.hostId, msg);
    for (const vid of room.viewers.keys()) sendToUser(vid, msg);
  }
  broadcastLiveUpdate();
}

const CALL_RELAY_TYPES = ['call-offer', 'call-answer', 'ice', 'call-reject', 'call-end', 'call-cancel'];
const LIVE_TYPES = ['live-join', 'live-offer', 'live-answer', 'live-ice', 'live-leave'];

/* Live signaling, relayed over the same WebSocket as calls. The
   server only relays between the host of a live stream and viewers
   who have joined its room — offers flow host -> viewer, answers
   viewer -> host, ICE only between those two parties. */
async function handleLiveSignal(user, msg) {
  const streamId = Number(msg.streamId);
  if (!streamId) return;

  if (msg.type === 'live-join') {
    let s = null;
    try {
      const { rows } = await pool.query('SELECT * FROM live_streams WHERE id = $1', [streamId]);
      s = rows[0] || null;
    } catch (_e) { s = null; }
    if (!s || s.status !== 'live' || s.hidden || s.user_id === user.id) {
      sendToUser(user.id, { type: 'live-ended', streamId, reason: 'unavailable' });
      return;
    }
    if (!liveRooms.has(streamId)) {
      liveRooms.set(streamId, { hostId: s.user_id, viewers: new Map() });
    }
    const room = liveRooms.get(streamId);
    room.viewers.set(user.id, true);
    sendToUser(user.id, {
      type: 'live-joined', streamId, hostId: s.user_id, title: s.title,
      viewerCount: room.viewers.size,
    });
    sendToUser(room.hostId, {
      type: 'live-viewer-join', streamId, viewerId: user.id,
      viewerName: user.display_name, viewerUsername: user.username,
      viewerCount: room.viewers.size,
    });
    sendLiveViewerCount(streamId);
    return;
  }

  const room = liveRooms.get(streamId);
  if (!room) return;
  const to = Number(msg.to);

  if (msg.type === 'live-leave') {
    if (room.viewers.delete(user.id)) {
      sendToUser(room.hostId, {
        type: 'live-viewer-leave', streamId, viewerId: user.id,
        viewerCount: room.viewers.size,
      });
      sendLiveViewerCount(streamId);
    }
    return;
  }

  if (!to || to === user.id) return;
  const iAmHost = room.hostId === user.id;
  const iAmViewer = room.viewers.has(user.id);
  if (!iAmHost && !iAmViewer) return;

  if (msg.type === 'live-offer') {
    // Offers only ever flow from the host to a joined viewer.
    if (!iAmHost || !room.viewers.has(to)) return;
  } else if (msg.type === 'live-answer') {
    // Answers only ever flow from a joined viewer back to the host.
    if (!iAmViewer || to !== room.hostId) return;
  } else if (msg.type === 'live-ice') {
    const counterpartOk = iAmHost ? room.viewers.has(to) : to === room.hostId;
    if (!counterpartOk) return;
  } else {
    return;
  }
  sendToUser(to, {
    ...msg,
    from: user.id,
    fromName: user.display_name,
    fromUsername: user.username,
  });
}

wss.on('connection', async (ws, req) => {
  let user = null;
  try {
    const url = new URL(req.url, 'http://localhost');
    const payload = jwt.verify(url.searchParams.get('token') || '', JWT_SECRET);
    const { rows } = await pool.query(
      'SELECT id, username, display_name FROM users WHERE id = $1', [payload.uid]
    );
    user = rows[0] || null;
  } catch (_e) { /* fall through to rejection */ }
  if (!user) { ws.close(4001, 'unauthorized'); return; }

  if (!onlineUsers.has(user.id)) onlineUsers.set(user.id, new Set());
  onlineUsers.get(user.id).add(ws);
  wsSend(ws, { type: 'presence', online: [...onlineUsers.keys()] });
  broadcastPresence();

  const relay = (to, msg) => sendToUser(to, {
    ...msg,
    from: user.id,
    fromName: user.display_name,
    fromUsername: user.username,
  });

  ws.on('message', async (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch (_e) { return; }
    if (msg && LIVE_TYPES.includes(msg.type)) {
      await handleLiveSignal(user, msg);
      return;
    }
    if (!msg || !CALL_RELAY_TYPES.includes(msg.type)) return;
    const to = Number(msg.to);
    if (!to || to === user.id) return;

    if (msg.type === 'call-offer') {
      // A call can only start between friends (mutual follows). The
      // offer is refused here and never reaches the other side.
      let friends = false;
      try { friends = await areFriends(user.id, to); } catch (_e) { friends = false; }
      if (!friends) {
        wsSend(ws, { type: 'call-not-friends', to });
        return;
      }
      clearCallSession(user.id, to);
      callSessions.set(callPairKey(user.id, to), {
        caller: user.id, callee: to, state: 'ringing', timer: null,
      });
      const delivered = sendToUser(to, {
        ...msg,
        from: user.id,
        fromName: user.display_name,
        fromUsername: user.username,
        callLimitSec: Math.floor(CALL_MAX_MS / 1000),
      });
      if (!delivered) {
        clearCallSession(user.id, to);
        wsSend(ws, { type: 'call-unavailable', to });
      }
      return;
    }

    if (msg.type === 'call-answer') {
      const s = callSessions.get(callPairKey(user.id, to));
      if (!s || s.state !== 'ringing' || s.caller !== to || s.callee !== user.id) return;
      s.state = 'connected';
      startCallLimitTimer(s);
      sendToUser(to, {
        ...msg,
        from: user.id,
        fromName: user.display_name,
        fromUsername: user.username,
        callLimitSec: Math.floor(CALL_MAX_MS / 1000),
      });
      return;
    }

    if (msg.type === 'ice') {
      // ICE is only relayed inside a call session accepted above, so
      // non-friends cannot exchange media-path messages either.
      if (!callSessions.has(callPairKey(user.id, to))) return;
      relay(to, msg);
      return;
    }

    // call-reject / call-end / call-cancel: tear the session down, then relay.
    clearCallSession(user.id, to);
    relay(to, msg);
  });
  ws.on('close', () => {
    const set = onlineUsers.get(user.id);
    if (set) {
      set.delete(ws);
      if (!set.size) onlineUsers.delete(user.id);
    }
    // If that was the user's last connection, end any call they are in.
    if (!onlineUsers.has(user.id)) {
      for (const s of [...callSessions.values()]) {
        if (s.caller === user.id || s.callee === user.id) {
          const peer = s.caller === user.id ? s.callee : s.caller;
          clearCallSession(s.caller, s.callee);
          sendToUser(peer, { type: 'call-end', reason: 'peer-offline', from: user.id });
        }
      }
      // Live streaming cleanup, same "last connection" rule: drop the
      // user from every room they were watching, and end any stream
      // they host — the media comes from the host's browser, so a
      // stream cannot outlive the host's connection.
      for (const [sid, room] of [...liveRooms.entries()]) {
        if (room.viewers.delete(user.id)) {
          sendToUser(room.hostId, {
            type: 'live-viewer-leave', streamId: sid, viewerId: user.id,
            viewerCount: room.viewers.size,
          });
          sendLiveViewerCount(sid);
        }
        if (room.hostId === user.id) endLiveStream(sid, 'host-offline');
      }
    }
    broadcastPresence();
  });
});

/* --------------------------------- startup -------------------------------- */

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'internal error' });
});

migrate()
  .then(async () => {
    // Streams live in the previous process have no signaling room or
    // media source any more; close them out instead of listing ghosts.
    await pool.query(
      "UPDATE live_streams SET status = 'ended', ended_at = now() WHERE status = 'live'"
    ).catch(() => {});
    // One-time seeding of the operator's own ad slots (no-op once the
    // ads table holds anything, including operator edits).
    await seedDefaultAds().catch((e) => console.error('default ads seed failed', e));
    server.listen(PORT, () => console.log(`Loop listening on :${PORT}`));
  })
  .catch((err) => {
    console.error('failed to migrate / start', err);
    process.exit(1);
  });

module.exports = app;
