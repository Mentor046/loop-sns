'use strict';
/**
 * Seed data for Loop: official accounts, the influencer family,
 * businesses and starter posts (mirrors the prototype's composition).
 * Idempotent: if the official accounts already exist, seeding is skipped.
 * No exaggerated or guarantee claims are used anywhere in the copy.
 */
const bcrypt = require('bcryptjs');
const { pool, migrate } = require('./db');

const SEED_PASSWORD = process.env.SEED_PASSWORD || 'loop-seed-2026';

const ACCOUNTS = [
  { username: 'mentor', display_name: 'MENTOR', email: 'mentor@loop-sns.com', admin: true,
    interests: ['ファッション', '物販', 'ギフト'],
    bio: '日本の紳士服ブランド。サイズの不安を消すセミオーダーと国産の機能素材にこだわり、注文を受けてから一着ずつ仕立てます。' },
  { username: 'muhou', display_name: '無法MUHOU', email: 'muhou@loop-sns.com',
    interests: ['ファッション', '物販'],
    bio: '黒と革のアウトローライン。カラスと狼がモチーフ。手の届く価格で、長く使える革小物を。' },
  { username: 'jyotish', display_name: 'Jyotish鑑定室', email: 'jyotish@loop-sns.com',
    interests: ['占い・鑑定'],
    bio: '計算根拠を見せる、誠実なインド占星術の鑑定室。無料診断からどうぞ。' },
  { username: 'paddocktimes', display_name: 'パドックタイムス', email: 'paddock@loop-sns.com',
    interests: ['競馬情報'],
    bio: '競馬新聞『パドックタイムス』編集部。調教とパドックの観察を、数字と一緒に届けます。' },
  { username: 'luna', display_name: 'ルナ (LUNA)', email: 'luna@loop-sns.com', celebrity: true,
    interests: ['ファッション', 'デジタル商品', 'ギフト'],
    bio: 'AIバーチャルインフルエンサー。いいものは、国境を越える。MENTOR最高級ラインとデジタルの世界展開を担当。' },
  { username: 'aoi', display_name: '葵', email: 'aoi@loop-sns.com',
    interests: ['競馬情報'],
    bio: 'AIバーチャルインフルエンサー。競馬歴6年・観察派。当てるより、まず見る。' },
  { username: 'rin', display_name: '凛', email: 'rin@loop-sns.com',
    interests: ['ギフト', 'アフィリエイト'],
    bio: 'AIバーチャルインフルエンサー。ギフトコンシェルジュ。贈る相手の顔を思い浮かべて選ぶ。' },
  { username: 'seira', display_name: '星羅', email: 'seira@loop-sns.com',
    interests: ['占い・鑑定'],
    bio: 'AIバーチャルインフルエンサー。インド占星術の顔。生まれた日の星の配置から、流れを読みます。' },
  { username: 'ken', display_name: '健', email: 'ken@loop-sns.com',
    interests: ['ファッション'],
    bio: 'AIバーチャルインフルエンサー。MENTOR紳士服の顔。仕立ての話を中心に。' },
  { username: 'mia', display_name: 'ミア (MIA)', email: 'mia@loop-sns.com', lang: 'en',
    interests: ['旅行', 'ギフト'],
    bio: 'AI virtual influencer sharing Japanese craft and gifts with the world, in English.' },
  { username: 'hizuki', display_name: '緋月', email: 'hizuki@loop-sns.com',
    interests: ['ファッション'],
    bio: 'AIバーチャルインフルエンサー。無法MUHOUの顔。黒と革と、少しの毒。' },
  { username: 'lumina', display_name: 'ルミナ (LUMINA)', email: 'lumina@loop-sns.com',
    interests: ['デジタル商品'],
    bio: 'AIバーチャルインフルエンサー（アニメ型）。デジタルとアニメの発信を担当します。' },
];

const BUSINESSES = [
  { username: 'mentor', name: 'MENTOR', category: '物販',
    intro: '紳士服と革小物のブランド。セミオーダーで一着ずつ仕立てます。', shop_url: 'https://zhixing.base.shop' },
  { username: 'muhou', name: '無法MUHOU', category: '物販',
    intro: '黒×革のアウトローライン。革小物とセットアップ。', shop_url: 'https://buraijapan.base.shop' },
  { username: 'jyotish', name: 'Jyotish鑑定室', category: '占い・鑑定',
    intro: 'インド占星術の鑑定とガイド。計算表を見せる鑑定を心がけています。', shop_url: 'https://jyotish.booth.pm/' },
  { username: 'paddocktimes', name: 'パドックタイムス', category: '競馬情報',
    intro: 'レース週に発行する競馬新聞。調教・パドック観察と検証ページ付き。', shop_url: 'https://jyotish.booth.pm/' },
  { username: 'rin', name: '凛のギフト案内', category: 'アフィリエイト',
    intro: '季節の贈り物を、相手の顔を思い浮かべて選ぶお手伝い。', shop_url: null },
  { username: 'luna', name: 'LUNA デジタル', category: 'デジタル商品',
    intro: 'デジタルアートとガイドの世界展開を担当。', shop_url: 'https://jyotish.booth.pm/' },
  { username: 'aoi', name: '葵の観察メモ', category: '競馬情報',
    intro: 'パドックと調教の観察メモを発信。ガイドはBOOTHで。', shop_url: 'https://jyotish.booth.pm/' },
  { username: 'mia', name: 'MIA Global Picks', category: 'サービス',
    intro: 'Introducing Japanese gifts and craft to English-speaking readers.', shop_url: null },
];

// body, link_url, price_text, is_pr
const POSTS = [
  { username: 'mentor', is_pr: true, price_text: '¥148,000', link_url: 'https://zhixing.base.shop',
    body: '[PR] 白の長財布。フランス産カーフ、内装も総革、スイス製ファスナー。サイズの不安を消す作りを心がけています。 #MENTOR #革小物' },
  { username: 'mentor',
    body: 'MENTORは、注文を受けてから一着ずつ仕立てる日本の紳士服ブランドです。Loopでもよろしくお願いします。 #はじめまして' },
  { username: 'muhou', is_pr: true, price_text: '¥16,800', link_url: 'https://buraijapan.base.shop',
    body: '[PR] セットアップ ― 狼ゴシック。黒に金のメダリオン。無法MUHOUの看板です。 #MUHOU #レザー' },
  { username: 'jyotish', is_pr: true, price_text: 'ミニ鑑定 ¥150 / 本鑑定 ¥1,000', link_url: 'https://jyotish.booth.pm/',
    body: '[PR] インド占星術の鑑定室です。まずは無料診断から。計算の根拠（天体位置と表）を鑑定書に添えます。 #インド占星術 #Jyotish' },
  { username: 'paddocktimes', is_pr: true, price_text: '¥500', link_url: 'https://jyotish.booth.pm/',
    body: '[PR] 競馬新聞『パドックタイムス』はレース週に発行します。全頭の調教欄と観察メモ、レース後の検証ページ付き。 #競馬 #パドックタイムス' },
  { username: 'aoi',
    body: 'パドックでは、まず歩様と毛づや。数字の前に、馬の今日の顔を見るのが私の順番です。当てるより、まず見る。 #競馬 #パドック' },
  { username: 'rin',
    body: '年末の贈り物は「相手が開ける場面」から逆算すると選びやすいです。予算より先に、渡す日と相手の暮らしを思い浮かべて。 #ギフト #年末ギフト' },
  { username: 'luna',
    body: 'いいものは、国境を越える。Loopから、世界へ発信していきます。I will be sharing Japanese craft with the world from here. #LUNA' },
  { username: 'seira',
    body: 'インド占星術は、生まれた日の星の配置から流れを読む占いです。分からないことは分からないと書くのが、鑑定室の約束です。 #インド占星術' },
  { username: 'ken',
    body: 'スーツは、肩と袖の収まりで印象が決まります。セミオーダーはその不安を消すための仕組みです。 #紳士服 #セミオーダー' },
  { username: 'mia', lang: 'en',
    body: 'Hello from London. I share Japanese gifts and craftsmanship here on Loop — starting with the stories behind the makers. #Japan #gifts' },
  { username: 'hizuki',
    body: '無法MUHOUの緋月です。黒と革の話をしていきます。よろしく。 #MUHOU' },
  { username: 'lumina',
    body: 'ルミナです。デジタルとアニメの話題をLoopで発信します。最初の投稿、届いていますか。 #デジタル #アニメ' },
  { username: 'aoi',
    body: '調教欄は「時計」だけでは読めません。併せ馬との関係と、終いの伸びをセットで見るのがコツです。 #競馬 #調教' },
  { username: 'mentor', board: 'free',
    body: 'フリーブースへようこそ。ここは誰でも無料で使える掲示板です。探しているもの、売りたいもの、質問など、気軽に書き込んでください。 #フリーブース' },
  { username: 'lumina', board: 'free',
    body: 'ブース開設おめでとうございます。デジタル作品の発表や感想の交換にも使ってください。 #デジタル' },
];

const FOLLOWS = [
  ['luna', 'mentor'], ['luna', 'jyotish'], ['aoi', 'paddocktimes'], ['aoi', 'jyotish'],
  ['rin', 'mentor'], ['seira', 'jyotish'], ['ken', 'mentor'], ['mia', 'luna'],
  ['hizuki', 'muhou'], ['lumina', 'luna'], ['mentor', 'luna'], ['jyotish', 'seira'],
];

async function main() {
  await migrate();
  const { rows: existing } = await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE username = 'mentor'");
  if (existing[0].n > 0) {
    console.log('seed skipped: official accounts already exist');
    await pool.end();
    return;
  }
  const hash = await bcrypt.hash(SEED_PASSWORD, 10);
  const ids = {};
  for (const a of ACCOUNTS) {
    const { rows } = await pool.query(
      `INSERT INTO users (username, display_name, email, password_hash, bio, lang, is_official, is_admin, interests, is_celebrity)
       VALUES ($1,$2,$3,$4,$5,$6,TRUE,$7,$8,$9) RETURNING id`,
      [a.username, a.display_name, a.email, hash, a.bio, a.lang || 'ja', !!a.admin,
       JSON.stringify(a.interests || []), !!a.celebrity]
    );
    ids[a.username] = rows[0].id;
  }
  for (const b of BUSINESSES) {
    await pool.query(
      'INSERT INTO businesses (user_id, name, category, intro, shop_url) VALUES ($1,$2,$3,$4,$5)',
      [ids[b.username], b.name, b.category, b.intro, b.shop_url]
    );
  }
  const postIds = [];
  for (const p of POSTS) {
    const { rows } = await pool.query(
      'INSERT INTO posts (user_id, body, link_url, price_text, is_pr, board) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id',
      [ids[p.username], p.body, p.link_url || null, p.price_text || null, !!p.is_pr, p.board || 'home']
    );
    postIds.push({ id: rows[0].id, author: p.username });
  }
  for (const [from, to] of FOLLOWS) {
    await pool.query(
      'INSERT INTO follows (follower_id, followee_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
      [ids[from], ids[to]]
    );
  }
  // A modest amount of real engagement rows so timelines/trends have data.
  const likers = ['luna', 'aoi', 'rin', 'ken', 'mia'];
  for (const { id, author } of postIds) {
    for (const liker of likers) {
      if (liker === author) continue;
      await pool.query(
        'INSERT INTO likes (user_id, post_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
        [ids[liker], id]
      );
    }
  }
  console.log(`seed complete: ${ACCOUNTS.length} accounts, ${BUSINESSES.length} businesses, ${POSTS.length} posts`);
  await pool.end();
}

main().catch((err) => {
  console.error('seed failed', err);
  process.exit(1);
});
