'use strict';
const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Render's managed Postgres requires SSL from external connections;
  // the internal connection string works without it, so keep SSL permissive.
  ssl: process.env.DATABASE_SSL === 'require'
    ? { rejectUnauthorized: false }
    : undefined,
});

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id            SERIAL PRIMARY KEY,
  username      TEXT UNIQUE NOT NULL,
  display_name  TEXT NOT NULL,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  bio           TEXT DEFAULT '',
  lang          TEXT DEFAULT 'ja',
  is_official   BOOLEAN DEFAULT FALSE,
  is_admin      BOOLEAN DEFAULT FALSE,
  -- Self-declared at signup: public figures (entertainers, athletes,
  -- creators). Shown with a dedicated "著名人" badge, separate from the
  -- official-account badge.
  is_celebrity  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Interest categories chosen at signup / profile edit (JSON array of
  -- category names). Used for friend search recommendations.
  interests     JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at    TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS follows (
  follower_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  followee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (follower_id, followee_id),
  CHECK (follower_id <> followee_id)
);

CREATE TABLE IF NOT EXISTS posts (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body       TEXT NOT NULL CHECK (char_length(body) <= 2000),
  link_url   TEXT,
  price_text TEXT,
  is_pr      BOOLEAN DEFAULT FALSE,
  -- 'home' = normal timelines, 'free' = the free booth (public board for
  -- text posts), 'special' = the special booth (media-centred board with
  -- images, polls and scheduled posts).
  board      TEXT NOT NULL DEFAULT 'home' CHECK (board IN ('home','free','special')),
  -- Scheduled posts (special booth): hidden from everyone but the author
  -- until this time is reached. NULL = published immediately.
  publish_at TIMESTAMPTZ,
  parent_id  INTEGER REFERENCES posts(id) ON DELETE CASCADE,
  -- Moderation: a post may be hidden ONLY when it is illegal content.
  -- There is deliberately no column or code path for suspending accounts.
  hidden         BOOLEAN DEFAULT FALSE,
  hidden_reason  TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS likes (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (user_id, post_id)
);

CREATE TABLE IF NOT EXISTS reposts (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (user_id, post_id)
);

CREATE TABLE IF NOT EXISTS saves (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (user_id, post_id)
);

CREATE TABLE IF NOT EXISTS businesses (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  category   TEXT NOT NULL CHECK (category IN
    ('物販','アフィリエイト','占い・鑑定','競馬情報','デジタル商品','サービス','その他')),
  intro      TEXT DEFAULT '',
  shop_url   TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Moderation is graduated: report -> warning -> hide the single post
-- (illegal content only). Accounts are never frozen or suspended.
CREATE TABLE IF NOT EXISTS reports (
  id          SERIAL PRIMARY KEY,
  post_id     INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason      TEXT NOT NULL,
  status      TEXT DEFAULT 'pending' CHECK (status IN ('pending','warned','hidden','dismissed')),
  created_at  TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS warnings (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id    INTEGER REFERENCES posts(id) ON DELETE SET NULL,
  message    TEXT NOT NULL,
  issued_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Attachments on posts: images, one music file and one video file
-- (home, free booth and special booth posts). Kept in the database
-- (bytea) at this scale and served through GET /api/media/:id. The kind
-- column tells the player apart from the image grid.
CREATE TABLE IF NOT EXISTS media (
  id         SERIAL PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  mime       TEXT NOT NULL,
  kind       TEXT NOT NULL DEFAULT 'image' CHECK (kind IN ('image','audio','video')),
  data       BYTEA NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- Polls on special-booth posts: 2-4 options stored as a JSON array,
-- exactly one vote per user (enforced by the primary key).
CREATE TABLE IF NOT EXISTS polls (
  id         SERIAL PRIMARY KEY,
  post_id    INTEGER UNIQUE NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  options    JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS poll_votes (
  poll_id      INTEGER NOT NULL REFERENCES polls(id) ON DELETE CASCADE,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  option_index INTEGER NOT NULL,
  created_at   TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (poll_id, user_id)
);

-- Works catalog (free listing since the 2026-12-20 pricing change):
-- independent artists and other creators
-- and public figures (actors, film directors, comedians, athletes, ...)
-- register their own works — songs, voice / audio pieces and video
-- works — granting Loop a licence to attach and stream them in posts.
-- A work becomes attachable only when status = 'active' (admin
-- approved after the operator check). The media and artwork bytes live in the
-- media table as rows with post_id NULL; they are served only through
-- the track endpoints, which enforce the status.
CREATE TABLE IF NOT EXISTS tracks (
  id               SERIAL PRIMARY KEY,
  owner_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title            TEXT NOT NULL,
  artist           TEXT NOT NULL,
  genre            TEXT,
  -- What kind of work this is: a song, a voice / audio piece (cheering
  -- messages, theme voices, ... by artists and public figures alike),
  -- a video work (films, comedy sketches, performances, ...), or
  -- anything else.
  category         TEXT NOT NULL DEFAULT 'music'
                     CHECK (category IN ('music','voice','other','video')),
  -- The kind of the registered media file itself: an audio file or a
  -- video file. Video works always have media_kind = 'video' (and
  -- category = 'video'); audio works keep category music/voice/other.
  media_kind       TEXT NOT NULL DEFAULT 'audio'
                     CHECK (media_kind IN ('audio','video')),
  -- Which of the two listing programs the work belongs to:
  -- 'artist'  = the artist program (music artists; audio works),
  -- 'creator' = the creator / public-figure program (actors, film
  -- directors, comedians, athletes, ...; video works mainly, audio
  -- also accepted). Listing is free (the old flat ¥980/month fee per
  -- program was abolished on 2026-12-20).
  program          TEXT NOT NULL DEFAULT 'artist'
                     CHECK (program IN ('artist','creator')),
  media_id         INTEGER REFERENCES media(id) ON DELETE SET NULL,
  artwork_media_id INTEGER REFERENCES media(id) ON DELETE SET NULL,
  -- When the artist ticked the rights/licence consent at registration.
  consent_at       TIMESTAMPTZ,
  status           TEXT NOT NULL DEFAULT 'pending_payment'
                     CHECK (status IN ('pending_payment','active','hidden','deleted')),
  created_at       TIMESTAMPTZ DEFAULT now()
);

-- Direct chat (1-to-1) between friends (mutual follows). Free for
-- friends. Read state lives on the message row (read_at). Chat content
-- is never inspected or moderated; the no-freeze policy applies here
-- exactly as everywhere else.
CREATE TABLE IF NOT EXISTS messages (
  id           SERIAL PRIMARY KEY,
  sender_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body         TEXT NOT NULL CHECK (char_length(body) <= 2000),
  read_at      TIMESTAMPTZ,
  created_at   TIMESTAMPTZ DEFAULT now(),
  CHECK (sender_id <> recipient_id)
);

CREATE INDEX IF NOT EXISTS idx_posts_created ON posts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_posts_user ON posts (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_posts_parent ON posts (parent_id);
CREATE INDEX IF NOT EXISTS idx_follows_followee ON follows (followee_id);

-- Migrations for databases created before the interests / free-booth
-- features. Idempotent and safe to run on every boot: existing rows keep
-- their data and simply gain the defaults.
ALTER TABLE users ADD COLUMN IF NOT EXISTS interests JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_celebrity BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE posts ADD COLUMN IF NOT EXISTS board TEXT NOT NULL DEFAULT 'home';
ALTER TABLE posts ADD COLUMN IF NOT EXISTS publish_at TIMESTAMPTZ;
-- Widen the board CHECK on databases created when only 'home'/'free'
-- existed. Dropping and re-adding the same-named constraint is idempotent.
ALTER TABLE posts DROP CONSTRAINT IF EXISTS posts_board_check;
ALTER TABLE posts ADD CONSTRAINT posts_board_check CHECK (board IN ('home','free','special'));
CREATE INDEX IF NOT EXISTS idx_posts_board ON posts (board, created_at DESC);
-- The kind column postdates the first media table (images only back then);
-- existing rows are images, which is exactly the default.
ALTER TABLE media ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'image';
ALTER TABLE media DROP CONSTRAINT IF EXISTS media_kind_check;
ALTER TABLE media ADD CONSTRAINT media_kind_check CHECK (kind IN ('image','audio','video'));
CREATE INDEX IF NOT EXISTS idx_media_post ON media (post_id, id);
CREATE INDEX IF NOT EXISTS idx_poll_votes_poll ON poll_votes (poll_id);
-- Track audio / artwork rows are not attached to a post, so media.post_id
-- must accept NULL (post attachments keep a real post_id as before).
ALTER TABLE media ALTER COLUMN post_id DROP NOT NULL;
-- A library work attached to a post is stored as JSON:
-- {type:'library', trackId, title, artist, category, mediaKind, program, artwork}.
ALTER TABLE posts ADD COLUMN IF NOT EXISTS music JSONB;
ALTER TABLE tracks ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'music';
ALTER TABLE tracks DROP CONSTRAINT IF EXISTS tracks_category_check;
ALTER TABLE tracks ADD CONSTRAINT tracks_category_check CHECK (category IN ('music','voice','other','video'));
-- Works catalog: registered files can be video as well as audio.
-- Existing rows are audio works, which is exactly the default.
ALTER TABLE tracks ADD COLUMN IF NOT EXISTS media_kind TEXT NOT NULL DEFAULT 'audio';
ALTER TABLE tracks DROP CONSTRAINT IF EXISTS tracks_media_kind_check;
ALTER TABLE tracks ADD CONSTRAINT tracks_media_kind_check CHECK (media_kind IN ('audio','video'));
-- The catalog is split into two programs (artist / creator). Existing
-- rows are audio works listed under the artist program, which is
-- exactly the default.
ALTER TABLE tracks ADD COLUMN IF NOT EXISTS program TEXT NOT NULL DEFAULT 'artist';
ALTER TABLE tracks DROP CONSTRAINT IF EXISTS tracks_program_check;
ALTER TABLE tracks ADD CONSTRAINT tracks_program_check CHECK (program IN ('artist','creator'));
CREATE INDEX IF NOT EXISTS idx_tracks_status ON tracks (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tracks_owner ON tracks (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages (sender_id, recipient_id, id);
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages (recipient_id, sender_id, id);
CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages (recipient_id, read_at);

-- Group chat: multi-member conversations built on the same principles
-- as the 1-to-1 chat — free of charge, friends (mutual follows) are
-- invited, and the no-freeze policy applies exactly as everywhere else.
-- Read state is per member (last_read_message_id) instead of per
-- message, so an "already read by N members" count can be derived.
CREATE TABLE IF NOT EXISTS chat_groups (
  id         SERIAL PRIMARY KEY,
  name       TEXT NOT NULL,
  owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS chat_group_members (
  group_id             INTEGER NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
  user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at            TIMESTAMPTZ DEFAULT now(),
  last_read_message_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (group_id, user_id)
);

-- A group message may be hidden ONLY when it is illegal content (same
-- graduated moderation as posts and streams: report -> warning ->
-- hide). Hiding replaces the body for every reader; the row stays so
-- the conversation order and read markers remain intact.
CREATE TABLE IF NOT EXISTS group_messages (
  id            SERIAL PRIMARY KEY,
  group_id      INTEGER NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
  sender_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body          TEXT NOT NULL CHECK (char_length(body) <= 2000),
  hidden        BOOLEAN DEFAULT FALSE,
  hidden_reason TEXT,
  created_at    TIMESTAMPTZ DEFAULT now()
);

-- Reports against a group message (the post-report flow cannot be
-- reused because reports.post_id must reference a post). Same
-- graduated statuses: pending -> warned / hidden / dismissed.
-- Warnings themselves go into the shared warnings table.
CREATE TABLE IF NOT EXISTS group_message_reports (
  id          SERIAL PRIMARY KEY,
  message_id  INTEGER NOT NULL REFERENCES group_messages(id) ON DELETE CASCADE,
  reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason      TEXT NOT NULL,
  status      TEXT DEFAULT 'pending' CHECK (status IN ('pending','warned','hidden','dismissed')),
  created_at  TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_group_members_user ON chat_group_members (user_id, group_id);
CREATE INDEX IF NOT EXISTS idx_group_messages_group ON group_messages (group_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_group_message_reports_status ON group_message_reports (status, created_at ASC);

-- Live streaming (WebRTC, one broadcaster to many viewers). A stream
-- row is created when the host goes live and flipped to 'ended' when
-- the stream stops. The media itself never touches the server (it
-- flows peer-to-peer); the server keeps the catalogue row, relays the
-- signaling and counts viewers. Moderation follows the same graduated
-- rule as posts: a stream may be hidden ONLY when it is illegal
-- content, and there is no account suspension anywhere.
CREATE TABLE IF NOT EXISTS live_streams (
  id           SERIAL PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title        TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'live' CHECK (status IN ('live','ended')),
  hidden       BOOLEAN DEFAULT FALSE,
  hidden_reason TEXT,
  peak_viewers INTEGER NOT NULL DEFAULT 0,
  created_at   TIMESTAMPTZ DEFAULT now(),
  ended_at     TIMESTAMPTZ
);

-- Reports against a live stream (the post-report flow cannot be reused
-- directly because reports.post_id must reference a post). Same
-- graduated statuses as post reports: pending -> warned / hidden /
-- dismissed. Warnings themselves go into the shared warnings table
-- with post_id NULL.
CREATE TABLE IF NOT EXISTS live_reports (
  id          SERIAL PRIMARY KEY,
  stream_id   INTEGER NOT NULL REFERENCES live_streams(id) ON DELETE CASCADE,
  reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason      TEXT NOT NULL,
  status      TEXT DEFAULT 'pending' CHECK (status IN ('pending','warned','hidden','dismissed')),
  created_at  TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_live_streams_status ON live_streams (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_live_reports_status ON live_reports (status, created_at ASC);

-- Sales ledger for the free + commission pricing model (user decision,
-- 2026-12-20): Loop itself is completely free — the paid plan tiers were
-- abolished — and the operator's only revenue is a commission: when a
-- product sells inside Loop (Business Plaza / works catalog), 10% of
-- the sale amount is the operator fee, charged to the seller. This
-- table only RECORDS sales and the fee that applies (10%, rounded down
-- to whole yen, computed by recordSaleLedger in src/server.js). Rows
-- stay in status 'recorded' and NOTHING is charged or collected while
-- the payment feature is not connected. When payments go live, the
-- checkout flow records each sale here and collects fee_amount_jpy;
-- the status CHECK is widened at that point (recorded -> charged ->
-- settled). buyer_id is optional because an in-Loop sale may be
-- recorded for a buyer who has no Loop account yet.
CREATE TABLE IF NOT EXISTS sales_ledger (
  id             SERIAL PRIMARY KEY,
  seller_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  buyer_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
  source         TEXT NOT NULL CHECK (source IN ('plaza','catalog')),
  item_ref       TEXT,
  item_title     TEXT,
  amount_jpy     INTEGER NOT NULL CHECK (amount_jpy >= 0),
  fee_rate       NUMERIC(5,4) NOT NULL DEFAULT 0.1000,
  fee_amount_jpy INTEGER NOT NULL CHECK (fee_amount_jpy >= 0),
  status         TEXT NOT NULL DEFAULT 'recorded' CHECK (status IN ('recorded')),
  created_at     TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sales_ledger_seller ON sales_ledger (seller_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sales_ledger_created ON sales_ledger (created_at DESC);

-- Notifications (user decision, 2026-12-20 — the "come back" mechanism
-- of the large platforms, in a basic form): a row is created when
-- someone follows you, likes or reposts your post, or replies to your
-- post, so the recipient has a reason to return. Read state lives on
-- the row (read_at); the header shows an unread badge only — no push,
-- no email, and nothing about the recipient is collected or sold.
-- Toggling the action off (unlike / unfollow) removes the row again.
-- The unique index keeps one row per (recipient, actor, type, post)
-- event; follow events have post_id NULL, folded to 0 by COALESCE.
CREATE TABLE IF NOT EXISTS notifications (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type       TEXT NOT NULL CHECK (type IN ('like','repost','reply','follow')),
  post_id    INTEGER REFERENCES posts(id) ON DELETE CASCADE,
  read_at    TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT now(),
  CHECK (user_id <> actor_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_notifications_event
  ON notifications (user_id, actor_id, type, COALESCE(post_id, 0));
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications (user_id, read_at);

-- Ad slots (user decision, 2026-12-20 — the ad-slot mechanism of the
-- large platforms): rows the OPERATOR manages (admin endpoints only)
-- that the client interleaves into the home timelines and the
-- discover feed at a fixed interval, always rendered with a visible
-- "広告 / Ad" label. For now the slots carry only the operator's own
-- products; no slots are sold to third parties and no reader data is
-- collected for them. Seeded once at startup when the table is empty
-- (see src/server.js).
CREATE TABLE IF NOT EXISTS ads (
  id         SERIAL PRIMARY KEY,
  title      TEXT NOT NULL,
  body       TEXT DEFAULT '',
  link_url   TEXT,
  price_text TEXT,
  active     BOOLEAN NOT NULL DEFAULT TRUE,
  sort       INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ads_active ON ads (active, sort, id);
`;

async function migrate() {
  await pool.query(SCHEMA);
}

module.exports = { pool, migrate };
