/** Fix steps for the environment the user says they run.
 *
 * Only an environment the user picked gets settings code: with "unknown" (or a
 * finding this file does not cover) no configuration is guessed, and the user is
 * told how to find out or whom to ask. The diagnosis itself is never used to pick
 * the environment, because a proxy in front can hide what really serves the site.
 */

export type FixEnv = "cloudflare" | "nginx" | "apache" | "cloud_run" | "unknown";

export const FIX_ENVS: { id: FixEnv; label: string; hint: string }[] = [
  { id: "cloudflare", label: "Cloudflare", hint: "Cloudflare の管理画面で設定" },
  { id: "nginx", label: "nginx", hint: "サーバーの nginx 設定ファイル" },
  { id: "apache", label: "Apache", hint: "サーバーの Apache 設定ファイル" },
  { id: "cloud_run", label: "Google Cloud Run", hint: "Google Cloud の管理画面とアプリ" },
  { id: "unknown", label: "分からない", hint: "管理担当者に確認する方法" },
];

export interface FixGuide {
  steps: string[];
  /** settings to paste, only for an environment the user chose */
  code?: { where: string; text: string };
  cautions: string[];
}

export interface GuideInput {
  id: string;
  title: string;
  summary: string;
  remediation: { steps: string[] };
}

const RECHECK = "設定を反映したら、結果画面の「再診断を実行」で、この項目が検出されなくなったかを確かめます。";

const UNKNOWN: FixGuide = {
  steps: [
    "サイトの管理担当者や制作会社に、この画面の「どう直すか」と問題の名前を送ってください。",
    "サイトがどこで動いているか（Cloudflare・nginx・Apache・Google Cloud Run など）を聞き、分かったら上で選び直してください。その環境に合わせた手順と設定例を表示します。",
    RECHECK,
  ],
  cautions: ["環境が分からないまま設定を変えると、サイトが表示されなくなることがあります。設定例は環境を選んだときだけ表示します。"],
};

/** Which missing headers the finding names, in a stable order. */
export function missingHeaders(f: GuideInput): string[] {
  const text = [f.title, f.summary, ...f.remediation.steps].join(" ");
  return ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]
    .filter((h) => text.includes(h));
}

const HEADER_VALUE: Record<string, string> = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

function headerGuide(env: FixEnv, f: GuideInput): FixGuide | null {
  const names = missingHeaders(f);
  if (!names.length) return null;
  const cautions = [
    ...(names.includes("Content-Security-Policy") ? ["Content-Security-Policy は、外部の画像やスクリプトを使うページを表示できなくすることがあります。先にテスト環境で表示を確かめてください。"] : []),
    ...(names.includes("Strict-Transport-Security") ? ["Strict-Transport-Security は、サイト全体が HTTPS で正しく表示されることを確かめてから追加してください。追加後は http に戻せなくなります。"] : []),
  ];
  if (env === "nginx") return {
    steps: ["nginx の設定ファイルの、このサイトの server ブロックに下の行を追加します。", "「sudo nginx -t」で設定に誤りがないことを確かめ、「sudo systemctl reload nginx」で反映します。", RECHECK],
    code: { where: "nginx（server ブロックの中）", text: names.map((h) => `add_header ${h} "${HEADER_VALUE[h]}" always;`).join("\n") },
    cautions,
  };
  if (env === "apache") return {
    steps: ["「sudo a2enmod headers」で headers モジュールを有効にします（有効なら不要です）。", "このサイトの VirtualHost に下の行を追加します。", "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。", RECHECK],
    code: { where: "Apache（VirtualHost の中）", text: names.map((h) => `Header always set ${h} "${HEADER_VALUE[h]}"`).join("\n") },
    cautions,
  };
  if (env === "cloudflare") return {
    steps: [
      ...(names.includes("Strict-Transport-Security") ? ["Strict-Transport-Security は、Cloudflare の「SSL/TLS」→「エッジ証明書」→「HTTP Strict Transport Security (HSTS)」で有効にします。"] : []),
      "そのほかのヘッダーは、「ルール」→「Transform Rules」→「レスポンスヘッダーの変更」で、下の名前と値を「静的」に設定して追加します。",
      RECHECK,
    ],
    code: { where: "Cloudflare（レスポンスヘッダーの変更に入力する名前と値）", text: names.filter((h) => h !== "Strict-Transport-Security").map((h) => `${h}: ${HEADER_VALUE[h]}`).join("\n") },
    cautions,
  };
  if (env === "cloud_run") return {
    steps: [
      "Cloud Run はアプリが返したヘッダーをそのまま返します。アプリ（またはフレームワーク）の設定で、下のヘッダーを応答に付けてください。",
      "前段にロードバランサがある場合は、バックエンドサービスの「カスタム レスポンス ヘッダー」でも追加できます。",
      RECHECK,
    ],
    code: { where: "応答に付けるヘッダー（名前と値）", text: names.map((h) => `${h}: ${HEADER_VALUE[h]}`).join("\n") },
    cautions,
  };
  return null;
}

function noTlsGuide(env: FixEnv, host: string): FixGuide | null {
  if (env === "cloudflare") return {
    steps: [
      "Cloudflare の「SSL/TLS」→「概要」で、暗号化モードを「フル（厳密）」にします。",
      "「SSL/TLS」→「エッジ証明書」で「常に HTTPS を使用」をオンにします。",
      RECHECK,
    ],
    cautions: ["「フル（厳密）」には、サーバー側にも有効な証明書が必要です。サーバーに証明書がないと、サイトが表示されなくなります。分からない場合は管理担当者に確認してください。"],
  };
  if (env === "nginx") return {
    steps: [
      "サーバーに証明書を用意します（例：Let's Encrypt の certbot。「sudo certbot --nginx -d " + host + "」で証明書の取得と設定を自動で行えます）。",
      "手動で設定する場合は、下のように http から https へ転送し、443番で証明書を使います。",
      "「sudo nginx -t」で確かめ、「sudo systemctl reload nginx」で反映します。",
      RECHECK,
    ],
    code: { where: "nginx（このサイトの設定ファイル）", text: [
      "server {",
      "    listen 80;",
      `    server_name ${host};`,
      "    return 301 https://$host$request_uri;",
      "}",
      "server {",
      "    listen 443 ssl;",
      `    server_name ${host};`,
      `    ssl_certificate     /etc/letsencrypt/live/${host}/fullchain.pem;`,
      `    ssl_certificate_key /etc/letsencrypt/live/${host}/privkey.pem;`,
      "    ssl_protocols TLSv1.2 TLSv1.3;",
      "    # ここに既存の location などの設定",
      "}",
    ].join("\n") },
    cautions: ["証明書のパスは、証明書を取得した方法によって異なります。"],
  };
  if (env === "apache") return {
    steps: [
      "サーバーに証明書を用意します（例：Let's Encrypt の certbot。「sudo certbot --apache -d " + host + "」で取得と設定を自動で行えます）。",
      "手動で設定する場合は、「sudo a2enmod ssl」を実行し、下のように http から https へ転送します。",
      "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。",
      RECHECK,
    ],
    code: { where: "Apache（このサイトの設定ファイル）", text: [
      "<VirtualHost *:80>",
      `    ServerName ${host}`,
      `    Redirect permanent / https://${host}/`,
      "</VirtualHost>",
      "<VirtualHost *:443>",
      `    ServerName ${host}`,
      "    SSLEngine on",
      `    SSLCertificateFile    /etc/letsencrypt/live/${host}/fullchain.pem`,
      `    SSLCertificateKeyFile /etc/letsencrypt/live/${host}/privkey.pem`,
      "    SSLProtocol -all +TLSv1.2 +TLSv1.3",
      "    # ここに既存の DocumentRoot などの設定",
      "</VirtualHost>",
    ].join("\n") },
    cautions: ["証明書のパスは、証明書を取得した方法によって異なります。"],
  };
  if (env === "cloud_run") return {
    steps: [
      "Cloud Run の URL（〜.run.app）は HTTPS で提供されます。独自ドメインは、Cloud Run のドメインマッピングかロードバランサで HTTPS にします（証明書は Google が自動で発行できます）。",
      "ロードバランサを使っている場合は、HTTPS のフロントエンド（Google マネージド証明書）を追加し、HTTP のフロントエンドは HTTPS への転送にします。",
      RECHECK,
    ],
    cautions: ["http で応答している原因が前段の別のサービスにあることもあります。分からない場合は管理担当者に確認してください。"],
  };
  return null;
}

function tlsGuide(env: FixEnv): FixGuide | null {
  if (env === "cloudflare") return { steps: ["「SSL/TLS」→「エッジ証明書」で「最小 TLS バージョン」を 1.2 にします。", RECHECK], cautions: [] };
  if (env === "nginx") return {
    steps: ["このサイトの server ブロックの ssl_protocols を下のようにします。", "「sudo nginx -t」で確かめ、「sudo systemctl reload nginx」で反映します。", RECHECK],
    code: { where: "nginx（server ブロックの中）", text: "ssl_protocols TLSv1.2 TLSv1.3;" }, cautions: ["証明書の期限切れや名前の不一致が原因の場合は、証明書の更新が必要です。"],
  };
  if (env === "apache") return {
    steps: ["このサイトの VirtualHost の SSLProtocol を下のようにします。", "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。", RECHECK],
    code: { where: "Apache（VirtualHost の中）", text: "SSLProtocol -all +TLSv1.2 +TLSv1.3" }, cautions: ["証明書の期限切れや名前の不一致が原因の場合は、証明書の更新が必要です。"],
  };
  if (env === "cloud_run") return {
    steps: ["ロードバランサを使っている場合は、SSL ポリシーで最小 TLS バージョンを 1.2 にします。", RECHECK],
    cautions: ["Cloud Run の URL（〜.run.app）を直接使っている場合、TLS の設定は Google が管理しています。"],
  };
  return null;
}

function poweredGuide(env: FixEnv): FixGuide | null {
  if (env === "nginx") return {
    steps: ["nginx の http ブロックに下の行を追加し、バージョンを表示しないようにします。アプリが付ける X-Powered-By も、転送時に取り除きます。", "「sudo nginx -t」で確かめ、「sudo systemctl reload nginx」で反映します。", RECHECK],
    code: { where: "nginx（http ブロック・転送する location の中）", text: "server_tokens off;\nproxy_hide_header X-Powered-By;" }, cautions: [],
  };
  if (env === "apache") return {
    steps: ["Apache の全体設定に下の行を追加します（Header には headers モジュールが必要です）。", "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。", RECHECK],
    code: { where: "Apache（全体の設定ファイル）", text: "ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By" },
    cautions: ["ServerTokens Prod でも「Apache」という名前は残ります。バージョン番号が消えれば、この項目の目的は満たせます。"],
  };
  if (env === "cloudflare") return {
    steps: ["Cloudflare のプロキシ（オレンジ色の雲）を通る通信では、Server ヘッダーは Cloudflare の値になります。DNS の設定でプロキシが有効か確認します。", "X-Powered-By は、「ルール」→「Transform Rules」→「レスポンスヘッダーの変更」で「削除」を選んで取り除けます。", RECHECK],
    cautions: [],
  };
  if (env === "cloud_run") return {
    steps: ["バージョンを含むヘッダーはアプリやフレームワークが付けています。アプリの設定でヘッダーを付けないようにします（例：Express では app.disable(\"x-powered-by\")）。", RECHECK],
    cautions: [],
  };
  return null;
}

function corsGuide(env: FixEnv): FixGuide | null {
  const first = "まず、CORS の設定がアプリとサーバーのどちらにあるかを確認します。アプリにある場合は、アプリで許可するオリジンを決まったものだけにします。";
  if (env === "nginx") return {
    steps: [first, "nginx で設定している場合は、許可するオリジンを一覧で決め、それ以外には返さないようにします（下の例の app.example.com を実際のオリジンに置き換えます）。", "「sudo nginx -t」で確かめ、「sudo systemctl reload nginx」で反映します。", RECHECK],
    code: { where: "nginx（map は http ブロック、add_header は server ブロック）", text: [
      "map $http_origin $cors_origin {",
      "    default \"\";",
      "    \"https://app.example.com\" $http_origin;",
      "}",
      "add_header Access-Control-Allow-Origin $cors_origin always;",
      "add_header Vary Origin always;",
    ].join("\n") },
    cautions: ["送られてきた Origin をそのまま返す設定（$http_origin を無条件に返すなど）は使わないでください。"],
  };
  if (env === "apache") return {
    steps: [first, "Apache で設定している場合は、許可するオリジンだけに一致する条件を付けます（下の例の app.example.com を実際のオリジンに置き換えます）。", "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。", RECHECK],
    code: { where: "Apache（VirtualHost の中）", text: [
      "SetEnvIf Origin \"^(https://app\\.example\\.com)$\" CORS_OK=$1",
      "Header always set Access-Control-Allow-Origin \"%{CORS_OK}e\" env=CORS_OK",
      "Header always merge Vary Origin",
    ].join("\n") },
    cautions: ["送られてきた Origin をそのまま返す設定は使わないでください。"],
  };
  if (env === "cloudflare" || env === "cloud_run") return {
    steps: [first, env === "cloudflare"
      ? "Cloudflare の「Transform Rules」で Access-Control-Allow-Origin を追加している場合は、そのルールを見直します。多くの場合はアプリ側の設定です。"
      : "Cloud Run では CORS はアプリが返しています。アプリの CORS 設定で、許可するオリジンを決まったものだけにします。", RECHECK],
    cautions: ["送られてきた Origin をそのまま返す設定は使わないでください。"],
  };
  return null;
}

function cookieGuide(env: FixEnv): FixGuide | null {
  const app = "Cookie はアプリが発行しています。アプリ（またはフレームワーク）の設定で、ログインなどに使う Cookie に Secure・HttpOnly・SameSite=Lax を付けます。";
  if (env === "nginx") return {
    steps: [app, "アプリを変えられない場合は、nginx（1.19.3 以降）の転送設定で属性を付けられます。", RECHECK],
    code: { where: "nginx（転送する location の中）", text: "proxy_cookie_flags ~ secure httponly samesite=lax;" },
    cautions: ["HttpOnly を付けると、ブラウザの JavaScript からその Cookie を読めなくなります。画面で Cookie を読んでいる場合は動作を確かめてください。"],
  };
  if (env === "apache" || env === "cloudflare" || env === "cloud_run") return {
    steps: [app, RECHECK],
    cautions: ["HttpOnly を付けると、ブラウザの JavaScript からその Cookie を読めなくなります。画面で Cookie を読んでいる場合は動作を確かめてください。"],
  };
  return null;
}

function modStatusGuide(env: FixEnv): FixGuide | null {
  if (env === "apache") return {
    steps: ["/server-status をこのサーバーの中からだけ見られるようにします（使っていなければ「sudo a2dismod status」で無効にします）。", "「sudo apachectl configtest」で確かめ、「sudo systemctl reload apache2」で反映します。", RECHECK],
    code: { where: "Apache（status の設定）", text: "<Location \"/server-status\">\n    SetHandler server-status\n    Require local\n</Location>" },
    cautions: [],
  };
  return { steps: ["この項目は Apache の機能（mod_status）によるものです。Apache を使っているか管理担当者に確認し、使っている場合は「Apache」を選んでください。", RECHECK], cautions: [] };
}

/** The fix guide for one finding in one environment, or null when none exists. */
export function fixGuide(f: GuideInput, env: FixEnv, host: string): FixGuide | null {
  const base = f.id.replace(/@.*$/, "");
  const guide = base === "f_l1_no_tls" ? noTlsGuide(env, host)
    : base === "f_l1_tls" ? tlsGuide(env)
    : base === "f_headers" ? headerGuide(env, f)
    : base === "f_powered" ? poweredGuide(env)
    : base === "f_l1_cors" ? corsGuide(env)
    : base === "f_l1_cookies" ? cookieGuide(env)
    : base === "f_l1_apache_mod_status" ? modStatusGuide(env)
    : null;
  if (env === "unknown") return fixGuideSupported(f) ? UNKNOWN : null;
  return guide;
}

export function fixGuideSupported(f: GuideInput): boolean {
  const base = f.id.replace(/@.*$/, "");
  if (base === "f_headers") return missingHeaders(f).length > 0;
  return ["f_l1_no_tls", "f_l1_tls", "f_powered", "f_l1_cors", "f_l1_cookies", "f_l1_apache_mod_status"].includes(base);
}
