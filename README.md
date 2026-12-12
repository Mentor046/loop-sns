# Loop — 本番用コードベース

X型SNS「Loop」の本番公開用コードベースです。試作（Museスペース）の機能仕様を引き継ぎ、Render にデプロイ可能な形に実装しています。

**サービス方針（創設方針）**: Loop は X のようなアカウント凍結を行いません（全員なし）。モデレーションは「通報 → 警告 → 投稿単位の非表示（違法コンテンツのみ）」の段階制で、アカウント停止のコードは意図的に存在しません。

## 構成

- Node.js + Express + PostgreSQL（`pg`）
- 認証: JWT（パスワードは bcrypt でハッシュ化）
- フロント: サーバー配信の単一HTML SPA（ビルド不要）`public/index.html`
- 法定ページ: `public/legal/`（利用規約・プライバシーポリシー・特定商取引法表記、いずれも下書き）

```
src/server.js   API + 静的配信（起動時にマイグレーション自動実行）
src/db.js       接続プールとスキーマ
src/seed.js     公式アカウント/ファミリー/ビジネス/初期投稿の投入
src/migrate.js  マイグレーション単体実行
public/         SPA と法定ページ
render.yaml     Render Blueprint（Web Starter + Postgres Basic）
```

## 機能

- ユーザー登録 / ログイン / ログアウト、プロフィール編集
- 投稿（500字目安・上限2,000字、商品リンク・価格・PRバッジ）、返信
- タイムライン4種（おすすめ＝実エンゲージメント集計 / フォロー中 / PR・商品 / 最新）＋保存済み
- いいね / リポスト / 保存 / フォロー、検索（投稿・ユーザー）、トレンド（直近7日のハッシュタグ実数集計）
- ビジネス広場: ビジネスプロフィール登録・編集・削除、カテゴリ7種と絞り込み、PR投稿一覧
- サブスク画面: Plus ¥1,580 / Premium ¥5,280 / Super ¥19,800 / Ultra ¥40,800（年額17%オフ表示）
  - **決済はスタブ**です（Stripe審査中）。「近日公開」表示のみで、課金は一切発生しません。
- JA / EN 切替（UI文字列）
- モデレーション: 通報 → 管理者の警告 → 違法コンテンツのみ投稿単位で非表示（`POST /api/admin/hide-post` は理由が `illegal:` で始まる場合のみ実行可能）

## 環境変数

| 変数 | 説明 |
|---|---|
| `DATABASE_URL` | PostgreSQL 接続文字列（Render では DB から自動注入） |
| `JWT_SECRET` | JWT 署名鍵（Render では自動生成。本番は長いランダム文字列） |
| `PORT` | 待ち受けポート（Render が自動設定） |
| `SEED_PASSWORD` | seed アカウント共通の初期パスワード（投入後すぐ変更すること） |
| `DATABASE_SSL` | 外部接続で SSL が必要な場合に `require` |

## ローカルでの動かし方

```bash
npm install
export DATABASE_URL=postgres://loop:loop@localhost:5432/loop
export JWT_SECRET=dev-secret
npm run migrate   # スキーマ作成（起動時にも自動実行されます）
npm run seed      # 初期データ投入（冪等：投入済みならスキップ）
npm start         # http://localhost:3000
```

seed アカウント（パスワードは `SEED_PASSWORD`、既定 `loop-seed-2026`）:
`mentor`（管理者）/ `muhou` / `jyotish` / `paddocktimes` / `luna` / `aoi` / `rin` / `seira` / `ken` / `mia` / `hizuki` / `lumina`

## Render へのデプロイ手順（アカウント登録後に実施）

1. Render で GitHub リポジトリを接続し、New > Blueprint で本リポジトリを選ぶ（`render.yaml` が Web Service Starter と PostgreSQL Basic を作成）。
2. 環境変数 `SEED_PASSWORD` を設定する（`sync: false` のため初回に手入力）。
3. デプロイ完了後、Shell またはワンオフジョブで `npm run seed` を実行する。
4. Web Service の Settings > Custom Domains で `loop-sns.com` を追加し、XServerドメイン側に Render が提示する DNS レコード（CNAME / A）を設定する。
5. seed アカウントのパスワードを変更する。
6. Stripe の審査完了後、決済を実装する（現状はスタブ。`src/server.js` の PLANS と `/api/plans/:id/subscribe` が接続点）。

## 注意

- 法定ページは下書きです。公開前に内容の最終確認をしてください。
- 利用規約には「アカウント凍結なし」の方針を明記しています。モデレーションで投稿を非表示にできるのは、理由が違法コンテンツの場合のみにサーバー側で制限されています。
