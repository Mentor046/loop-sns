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
const POST_LIMIT = 500;        // characters for free accounts
const POST_LIMIT_PAID = 2000;  // long-post allowance shown on the plans page (stub)

app.disable('x-powered-by');
// The composers upload attachments as base64 JSON (up to 4 images of 5MB
// plus one 10MB music file is roughly 40MB encoded), so creating a post
// needs a much larger body limit than the rest of the API. This parser
// runs first for POST /api/posts only; body-parser marks the request as
// parsed, so the small global parser below then skips those requests.
app.post('/api/posts', express.json({ limit: '48mb' }));
app.use(express.json({ limit: '256kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.static(path.join(__dirname, '..', 'public')));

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

/* --------------------------------- posts --------------------------------- */

const POST_SELECT = `
  SELECT p.id, p.body, p.link_url, p.price_text, p.is_pr, p.parent_id,
         p.board, p.hidden, p.created_at, p.publish_at,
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

/* Music attachments (home / free booth): one file per post, at most 10MB,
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
   single optional music file of a post. */
function validateAudio(input) {
  if (input === undefined || input === null) return { item: null };
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'music must be a single file' };
  }
  const kind = AUDIO_MIME_KIND[input.mime];
  if (!kind || typeof input.data !== 'string') {
    return { error: 'music must be mp3, m4a, wav or ogg' };
  }
  const buf = Buffer.from(input.data, 'base64');
  if (!buf.length || buf.length > AUDIO_MAX_BYTES) {
    return { error: 'music must be at most 10MB' };
  }
  if (sniffAudioKind(buf) !== kind) {
    return { error: 'music data does not match its declared type' };
  }
  return { item: { mime: AUDIO_KIND_MIME[kind], data: buf } };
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

app.post('/api/posts', authRequired, async (req, res) => {
  const { body, linkUrl, priceText, isPr, parentId, board, media, audio, poll, publishAt } = req.body || {};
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
     images in every board, one music file on home / free-booth posts.
     Polls and scheduling remain special-booth only; fields a board does
     not support are ignored. */
  let mediaItems = [];
  let audioItem = null;
  let pollOptions = null;
  let publishAtTs = null;
  if (!parent) {
    const mv = validateMedia(media);
    if (mv.error) return res.status(400).json({ error: mv.error });
    mediaItems = mv.items;
    if (postBoard !== 'special') {
      const av = validateAudio(audio);
      if (av.error) return res.status(400).json({ error: av.error });
      audioItem = av.item;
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
  if (!text && !mediaItems.length && !audioItem && !pollOptions) {
    return res.status(400).json({ error: 'post body required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `INSERT INTO posts (user_id, body, link_url, price_text, is_pr, parent_id, board, publish_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
      [req.user.id, text, link, priceText ? String(priceText).slice(0, 60) : null, !!isPr, parent, postBoard, publishAtTs]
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
    if (pollOptions) {
      await client.query(
        'INSERT INTO polls (post_id, options) VALUES ($1, $2)',
        [postId, JSON.stringify(pollOptions)]
      );
    }
    await client.query('COMMIT');
    const { rows: full } = await pool.query(postQuery(req.user.id) + ' WHERE p.id = $1', [postId]);
    res.status(201).json({ post: full[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/* Serves one attachment (image or music). Media of hidden posts is not
   served, and media of a still-scheduled post is visible only to its
   author. Single-range requests are honoured so the audio player can
   seek. */
app.get('/api/media/:id', authOptional, async (req, res) => {
  const meId = req.user ? req.user.id : 0;
  const { rows } = await pool.query(
    `SELECT m.mime, m.data FROM media m JOIN posts p ON p.id = m.post_id
     WHERE m.id = $1 AND NOT p.hidden
       AND (p.publish_at IS NULL OR p.publish_at <= now() OR p.user_id = $2)`,
    [req.params.id, meId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'media not found' });
  const buf = rows[0].data;
  res.setHeader('Content-Type', rows[0].mime);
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
  res.send(buf);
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

function toggle(table) {
  return async (req, res) => {
    const postId = req.params.id;
    const { rows } = await pool.query(
      `SELECT id FROM posts WHERE id = $1 AND NOT hidden
         AND (publish_at IS NULL OR publish_at <= now() OR user_id = $2)`,
      [postId, req.user.id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'post not found' });
    const del = await pool.query(
      `DELETE FROM ${table} WHERE user_id = $1 AND post_id = $2`,
      [req.user.id, postId]
    );
    let active = false;
    if (!del.rowCount) {
      await pool.query(`INSERT INTO ${table} (user_id, post_id) VALUES ($1, $2)`, [req.user.id, postId]);
      active = true;
    }
    const { rows: c } = await pool.query(
      `SELECT COUNT(*)::int AS n FROM ${table} WHERE post_id = $1`, [postId]
    );
    res.json({ active, count: c[0].n });
  };
}
app.post('/api/posts/:id/like', authRequired, toggle('likes'));
app.post('/api/posts/:id/repost', authRequired, toggle('reposts'));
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
              EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)::bool AS is_following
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
            EXISTS(SELECT 1 FROM follows WHERE follower_id = $2 AND followee_id = u.id)::bool AS is_following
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

/* ------------------------------ subscriptions ----------------------------- */
/* Payment is a stub until the Stripe account review completes.
   No charge is made and no card is collected. */

const PLANS = [
  { id: 'free',    name: 'Free',    monthly: 0,     yearly: 0,
    perks_ja: ['投稿・コメント（返信）・いいね・リポスト・保存', '友達サーチとおすすめユーザー',
               'フリーブースの利用', 'ビジネス広場への登録', '興味カテゴリ設定'],
    perks_en: ['Post, reply, like, repost and save', 'Friend search & recommended users',
               'Free booth access', 'Business Plaza listing', 'Interest categories'],
    note_ja: '認証バッジ、2,000字の長文投稿、返信の優先表示などは有料プランの特典です。',
    note_en: 'Verified badge, 2,000-char long posts and reply boost are paid-plan perks.' },
  { id: 'plus',    name: 'Plus',    monthly: 1580,  yearly: 15800,
    perks_ja: ['認証バッジ', '投稿の編集', '2,000字の長文投稿', '広告が少なめ'],
    perks_en: ['Verified badge', 'Post editing', '2,000-char long posts', 'Fewer ads'] },
  { id: 'premium', name: 'Premium', monthly: 5280,  yearly: 52800,
    perks_ja: ['Plusの全特典', '返信の優先表示', 'PR投稿の優先表示', '広告なし'],
    perks_en: ['Everything in Plus', 'Reply boost', 'PR post priority', 'No ads'] },
  { id: 'super',   name: 'Super',   monthly: 19800, yearly: 198000,
    perks_ja: ['Premiumの全特典', 'AI機能 15倍', '優先サポート'],
    perks_en: ['Everything in Premium', 'AI perks 15x', 'Priority support'] },
  { id: 'ultra',   name: 'Ultra',   monthly: 40800, yearly: 408000,
    perks_ja: ['Superの全特典', 'AI機能 50倍', '最優先表示'],
    perks_en: ['Everything in Super', 'AI perks 50x', 'Top priority placement'] },
];

app.get('/api/plans', (_req, res) => {
  res.json({ plans: PLANS, billing: 'coming_soon', note: '決済機能は近日公開。現在は課金されません。' });
});

app.post('/api/plans/:id/subscribe', authRequired, (_req, res) => {
  res.status(503).json({ error: 'billing_coming_soon', message: '決済機能は近日公開です。課金は発生しません。' });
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

/* --------------------- voice calls (WebRTC signaling) -------------------- */
/* Free 1-to-1 voice calls between users. This server only relays the
   WebRTC signaling messages (offer / answer / ICE) over WebSocket;
   the audio itself flows peer-to-peer. A public STUN server is used
   and there is deliberately no TURN server, so calls may not connect
   behind strict NATs (the UI states this). Calls work regardless of
   follow relationships; the callee can always decline. */

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const onlineUsers = new Map(); // userId -> Set<ws>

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

const CALL_RELAY_TYPES = ['call-offer', 'call-answer', 'ice', 'call-reject', 'call-end', 'call-cancel'];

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

  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch (_e) { return; }
    if (!msg || !CALL_RELAY_TYPES.includes(msg.type)) return;
    const to = Number(msg.to);
    if (!to || to === user.id) return;
    const delivered = sendToUser(to, {
      ...msg,
      from: user.id,
      fromName: user.display_name,
      fromUsername: user.username,
    });
    if (!delivered && msg.type === 'call-offer') {
      wsSend(ws, { type: 'call-unavailable', to });
    }
  });
  ws.on('close', () => {
    const set = onlineUsers.get(user.id);
    if (set) {
      set.delete(ws);
      if (!set.size) onlineUsers.delete(user.id);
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
  .then(() => {
    server.listen(PORT, () => console.log(`Loop listening on :${PORT}`));
  })
  .catch((err) => {
    console.error('failed to migrate / start', err);
    process.exit(1);
  });

module.exports = app;
