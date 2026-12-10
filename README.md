# kevs

CISA / ENISA(EUVD) / CIRCL / VulnCheck の4つのKEV(Known Exploited
Vulnerabilities)カタログを横断し、いずれか1つにでも掲載されているCVEを
一覧で確認できる軽量ビューワー。サーバ不要(GitHub Actions + GitHub Pages +
クライアントサイドJSのみ)。

表示言語は英語(グローバル利用を想定)。CVE ID / Date Published / First
Listed / Days / CVSS Score / AV・AC・AT・PR・UI / EPSS / 各カタログ掲載有無 /
Vendor / Product / Attack type / Affected if でフィルタ・ソートできる。
ツールバーの **Columns** ボタンで列の表示・非表示を切り替え可能(Days・
AV/AC/AT/PR/UI・EPSS・Attack type・Affected ifは既定で非表示)。Attack typeと
Affected ifは試行中の列で、精度しだいで取りやめる可能性がある(下の
「試行中の列」を参照)。

- **Days**: Date Published(cve.org)からFirst Listed(現在含まれている
  カタログの中で一番早い掲載日)までの日数。カタログを除外すると
  First Listed同様に再計算される。マイナス値は、cve.orgの正式公開日より
  前に悪用が報告されていたことを意味する。
- **AV / AC / AT / PR / UI**: CVSS Scoreの元になったベクトル(CVEレコードの
  `vectorString`)を画面側で分解した5列。順に Attack Vector / Attack
  Complexity / Attack Requirements / Privileges Required / User
  Interaction。Vulnrichment Viewerの同名の列と同じ作りで、値はCVSSの
  略号のまま(N・L・H など)表示する。ATはCVSS v4.0にしか無いので、
  v3.x以前のベクトルの行では空になる。各列の絞り込みには、値が無い行を
  選ぶ「(No value)」がある(ベクトルが無い行は全体の27%あり、それが
  黙って消えないようにする)。Vulnrichment Viewerで各選択肢の先頭に出る
  「(No assessment)」と同じ働きで、表示名と位置は、この表のCVSS Scoreの
  「(No score)」に合わせて末尾に置いている。Vulnrichment Viewerと違う点は、
  ACの選択肢にCVSS v2.0にしか無い「M」があること(v2.0のベクトルしか
  無い行が1行あり、その値を選べるようにするため。v2.0にはPR・UIが
  無いので、その行のPR・UIは空)。

### 試行中の列: Attack type / Affected if

どちらも、CVEレコードの題名・説明文・CWE・CVSSベクトルに**キーワードの
規則**を当てて機械的に付けている(2026-12-10追加)。人がCVEを読んで
判定したものではないので、誤りがある前提で使う。しばらく運用して精度を
見て、良くなければ取りやめる。規則は `scripts/classify_cve.py` の1ファイルに
まとめてあり、ビルドのたびに全行へ当て直すので、規則を直せば次の更新で
全行に反映される(レコードの読み直しは要らない)。

材料はCVEレコード(表のCVE IDのリンク先と同じもの)だけで、CISAや
VulnCheckの説明文、NVD、ベンダーの告知は使っていない。Affected ifでは、
表のVendor / Productの名前も見る。規則と、規則の中の一覧(Webで使う製品、
機器のメーカー、CWEと種別の対応)は、このプロジェクトで作ったもので、
外部の公式な分類に基づくものではない。

- **Attack type**: 攻撃者が何を得るか。値は Code execution / Privilege
  escalation / Auth bypass / File write / upload / Path traversal /
  Information disclosure / Security feature bypass / Spoofing / Denial of
  service / Memory corruption(メモリ破壊とだけ書かれ、結果が書かれて
  いないもの)と、手口の名前で通っている SQL injection / SSRF / XSS / CSRF。
  説明文に複数の結果が書かれているとき(「コード実行またはDoS」)は、重い方を
  1つ出す。題名が結果や手口を言っていれば、題名を採る(長い説明文は、ついでに
  別のことにも触れるため)。ただし、題名が入口(認証の回避、ファイルの
  アップロード、パストラバーサル)で、説明文にコード実行まで書いてあれば
  Code executionにする。題名が欠陥の名前だけのとき(「Improper Signature
  Validation」など)は、説明文に書かれた結果で決める。言い回しで決まらない
  ときだけCWEで補う。どちらでも決まらない行は「-」で、絞り込みでは
  「(Not classified)」。
  証明書の検証の回避は Auth bypass にする(証明書は相手が誰かを確かめる
  手段であり、CWEの体系でも CWE-295 は「Improper Authentication」の下に
  ある)。データに付いた署名の検証の回避は Security feature bypass のまま。
  - 付いた割合: 6,328行中5,939行(93.9%)。
  - 正しさ: 無作為の200件を1件ずつ読んで確かめたところ、最初の規則では
    付いた190件のうち誤りが8件だった(正しいのは約96%)。見つかった誤りの型を
    規則に反映したあとは、同じ200件で、付いた195件のうち誤りが3件(同じ
    200件を見ながら直したので、甘い数字)。Oracleの定型文(欠陥の種類を
    書かず、影響だけを書く)などは直しきれていない。
- **Affected if**: そのCVEが自分の環境に関係するのはどういうときか。
  「自分の何かがネットワークから届く」「誰かが何かを開く」「攻撃者がすでに
  中にいる」「自作アプリに組み込んだ部品である」のどれかを、次の形の文で出す。
  - `Reachable: HTTP(S) · management interface (router) (likely)`
  - `Reachable: HTTP(S) · user-facing public site (WordPress plugin / theme)`
  - `Reachable: HTTP(S) · side not stated`
  - `Reachable: SNMP` / `Reachable: entry point not stated`
  - `Built with: component in your own application`
  - `Someone opens: crafted web page or link` / `Someone opens: crafted file`
  - `Attacker already inside: local access`

  絞り込みは文そのものではなく、文の種類(8種類と「(Not classified)」)を
  チェックで選ぶ。
  - 説明文に書いていないことは「not stated」と出す。推定は2種類だけで、
    どちらにも「(likely)」を付ける: (1) ルーター・カメラ・プリンターなど
    機器のWeb画面は管理画面とみなす、(2) 説明文にWebとは書いていないが、
    製品がWebで使うものだと分かっている(SharePoint、TeamCityなど、規則の
    中の一覧にある製品)。次の2つは、どちら側かを推定しない。
    ファイアウォールやVPN装置は、利用者のログイン画面と管理画面の両方を
    持つ。NASは、Web画面が1つで、管理者だけでなく一般の利用者もログインして
    使う( `side not stated (NAS)` と出す)。
  - 利用者の操作が要るものは、文の末尾に「needs a user click」を付ける。
    付けるのは、CVSSが「利用者の操作が要る」(UIがN以外)と言っているとき
    と、欠陥そのものがXSS・CSRF(Attack typeがXSSかCSRF)またはopen
    redirectのとき。説明文がXSSやCSRFに触れているだけ(権限チェックの
    欠落の説明に「CSRFのチェックも無い」と添えてある、など)では付けない。
  - 説明文に、管理側と利用者のログイン入口の両方が入口として書いてある
    ときは、`management interface or user-facing (login portal)` と出し、
    どちらの絞り込みにも出す。説明文に貼られた参考リンクのURLは、Webか
    どうかの根拠にしない。
  - 内訳(6,328行): ネットワークから届くと成立する行が4,909行。そのうち
    HTTP(S)が3,915行(管理側541、利用者側1,589、両方1、どちら側か書いて
    いない1,784)、ほかのサービス名が分かる行が216行、入口が書いていない
    行が778行。管理側541行のうち、説明文に明記があるのは106行で、残り
    435行は機器であることからの推定。ポート番号は、説明文にほとんど書かれて
    いないので出していない。
  - 正しさ: 手作業で判定した200件(2026-12-08の試行)と突き合わせると、
    種類まで同じが68%、規則が「書いていない」と答えて手の判定より粗い
    だけのものが22%、食い違いが10%だった。食い違いの多くは、手の判定が
    製品の知識やCISAの説明から推定していた行である。
- **元になる文面**: 規則に当てる題名・説明文(先頭1,000文字まで)・CWEは、
  CVEレコードを読むときに `data/cve_metadata_cache.json` へ一緒に保存して
  いる。この3項目を持たない古いエントリは読み直しの対象になるので、追加後の
  最初の実行は全件の読み直しになる(下の「読み直しの判断」を参照)。
  キャッシュは約2.1MBから約5.1MBに、 `kevs.json` は約3.4MBから約4.2MBに
  増える。
- **レコードの最終更新日はキャッシュにだけ持つ**: レコードが最後に
  書き換えられた日( `dateUpdated` 。CNAによる修正も、CISAなどADPによる
  追記も含む)を、キャッシュの `date_updated` に保存している。「この値は
  いつ時点のレコードから出たのか」を調べるためのもので、表には出して
  いない( `kevs.json` にも入れていない)。2026-12-10に「Record Updated」
  という列として一度公開したが、同じ日に外した。書き換えの大半は表に
  使わない付帯情報の追記なので、日付が動いても、利用者にはその行の何が
  変わったのかが分からないためである。値が実際に変わった行は、次の
  「変わった印」で分かる。レコードそのものは、カタログに載った直後に
  よく書き換えられる(2026-12-10に更新履歴で数えたところ、直近30日に
  載った494行のうち97行が、載った翌日以降に更新されていた。それより前に
  載った5,834行では123行)。
- **変わった印(●)**: CVEレコードが書き換えられて Attack type か Affected if の
  値が変わると、その値の前に14日間「●」が付く。マウスを置くと、変わった日と
  前の値が出る。ビルドのたびに、置き換える前の `kevs.json` と比べ、値が
  変わった行に前の値と日付( `attack_type_was` / `attack_type_changed_at` 、
  `affected_if_was` / `affected_if_changed_at` )を残している(60日で消す)。
  次の2つには印を付けない。(1) 規則を直したことによる変化(CVEについての
  新しい情報ではないため。 `meta.json` の `rules` に規則のファイルの指紋を
  入れ、前回と指紋が違うビルドでは印を付けない)。(2) 値が無かった行に
  初めて値が付いたとき(レコードが公開された、読み直しが済んだ、という
  だけのため)。
  印が付くのは稀である。2026-12-10に、直近30日に載って更新の多かった
  45行について、レコードの過去の版をすべて読み直して確かめたところ、値が
  変わっていたのは1行だった。レコードの書き換えの大半は、表に使わない
  付帯情報の追記である(2026-12-09朝から翌日までに更新日が動いた15件の
  うち、14件は表に使う項目が何も変わっていなかった)。
- **やめるとき**: `scripts/classify_cve.py` を消し、 `build.py` の
  「trial columns」と書いた行と行の3項目( `attack_type` / `affected_if` /
  `affected_if_kind` )、「Changed recently」と書いた箇所、
  `fetch_cve_metadata.py` の3項目( `title` / `description` / `cwes` )、
  `app.js` の「trial columns」「Changed recently」と書いた箇所を消す。

### フィルタ・ソート状態のURL共有

フィルタ内容・ソート順・除外カタログ(×ボタン)・列の表示/非表示(Columns
ボタン)は、すべてブラウザのアドレスバーの `?s=...` パラメータに自動的に
反映される(`history.replaceState`のため、変更のたびに閲覧履歴が増えることは
ない)。そのURLをそのまま他人に共有すれば、開いた相手にも同じ絞り込み・
並び替え・列構成が再現される。サーバ側での保存は一切行わない
(URLだけで完結)。ツールバーの **Reset** ボタンで `?s=` の付かない
素のURLに移動し、全ての状態を初期化できる。

状態には版番号( `v` )を入れている。共有リンクの「非表示の列」の一覧は、
そこに載っていない列をすべて表示する、という意味で復元されるため、
そのままだと列を追加するたびに、古いリンクを開いた人にだけ新しい列が
表示されてしまう。そこで、リンクが作られたあとに追加された列(版2で
AV/AC/AT/PR/UI、版3でAttack typeとAffected if。`v` が無いリンクは版1として
扱う)は、リンクの内容にかかわらず既定の表示(非表示)のままにしている。今後列を追加するときは
`app.js` の `URL_STATE_VERSION` を上げ、`COLUMN_ADDED_IN_VERSION` に
その列を足す。

### ソーシャル共有ボタン・ANTERASロゴ

ページ下部(フッター)左側に X / LinkedIn / Reddit / WhatsApp への共有
アイコン(各社の公式ブランドカラー・形状のSVGをインライン埋め込み、
外部アイコンCDNには依存しない)を設置。クリック時点の `location.href`
を使うため、`?s=` が付いていればそのフィルタ・ソート状態ごと共有される。
X/Reddit/WhatsAppは共有リンクのURLパラメータで本文サンプルも渡すが、
LinkedInの共有エンドポイントはURL以外のパラメータを受け付けないため、
`<head>` の `og:title` / `og:description` でLinkedInのスクレイパーに
本文サンプルを渡している。ヘッダーには置かず、フッターに留めることで
控えめな見た目にしている。

フッター右側には Macnica ANTERAS
( https://www.macnica.co.jp/business/security/manufacturers/anteras/ )
へのロゴリンクを設置。ロゴ画像自体は透過PNGで文字が黒色のため、
ダークモードでも視認できるよう小さな白背景チップを敷いている。

## データソースと取得方法

| カタログ | 取得方法 | 認証 |
|---|---|---|
| CISA | 公開JSON( `known_exploited_vulnerabilities.json` )を1回取得 | 不要 |
| ENISA (EUVD) | `/api/kev/dump` を1回取得(全件ダンプ) | 不要 |
| CIRCL | `vulnerability.circl.lu/api/kev/` をページング取得 | 不要 |
| VulnCheck | `/v3/backup/vulncheck-kev` で全件バックアップzipのURLを取得しダウンロード | APIキー(Bearer) |

**Previdian(旧KEVIntel)は2026-11-25に対象から外した:** 当初は5つ目の
カタログとして掲載していたが、Previdianが2026-11-19に規約を改定して
無料枠を閉じ、このプロジェクトのAPIキーが属していたアカウントも削除
された。以後 `/api/v2/kevs` は401を返し、当時は1つでも取得に失敗すると
ビルド全体を中断する仕様だったため、2026-11-20から自動更新が止まっていた。
外した時点(6,095件)での影響は、Previdianにしか載っていない14件が
表から消え、Previdianが単独で最初に掲載していた253件のFirst Listedが
遅い日付に変わる、というもの。`scripts/fetch_kevintel.py` は残してあるが
呼び出していない。

**ENISA・CIRCLの掲載判定について:** どちらも「自前のKEVカタログ」を謳って
いるが、実データはCISA KEV(および他カタログ)を丸ごと自社DBに取り込んで
再公開しているだけの割合が非常に大きい。CISAの列と重複した情報になって
しまうため、この2列は**そのカタログ独自の情報のみ**を「掲載あり」とする
仕様にしている:
- **ENISA**: `sources` に `eukev_kev`(ENISA独自のEU域内調査によるタグ)
  が含まれるエントリのみ対象。`cisa_kev` タグのみ(CISAの単純ミラー、
  1,708件)は対象外。→ 158件(うち114件は `cisa_kev` タグも付いている。
  2026-12-10時点)。
- **CIRCL**: `gcve.origin_uuid` がCIRCL自身の一次情報(「CIRCL Local」)
  であるエントリのみ対象(サーバー側の `vulnerability_lookup_origin`
  フィルタで絞り込み)。`cisa-kev` / `kevintel` / `shadowserver` /
  `enisa-cnw-kev` からのミラーは対象外(これらだけでCIRCLの生データの
  大半を占める。特にShadowserverは今回の4カタログに含まれない別ソース)。
  → 30件(2026-12-10時点)。

### Date Published / CVSS Score(とベクトル) / Vendor / Product の補完

上記4カタログのどれかに挙がった時点で、CVE Program公式のCVE List
(GitHubの `CVEProject/cvelistV5` )から、そのCVEのレコード(1 CVEにつき
JSONファイル1つ)を `raw.githubusercontent.com` 経由で読んで補完する。
認証は不要。読んだ内容は `data/cve_metadata_cache.json` にキャッシュし、
通常の実行では「キャッシュに無いCVE」と「レコードが更新されたCVE」だけを
読む。実装は `scripts/fetch_cve_metadata.py` 。

**2026-12までは cve.org のAPI( `cveawg.mitre.org/api/cve/{id}` )から
取得していた。** レコードの中身は同じである(cvelistV5はこのAPIから
約7分おきに生成されている。2026-12-08に22件を両方から取って比べ、20件は
JSON全体が一致、未公開の2件はどちらも404)。乗り換えた理由は、cvelistV5に
だけ**更新履歴**があること。どのレコードがいつ追加・更新されたかが
`cves/deltaLog.json` (直近約30日分)で公開されており、APIにはこれに
当たるものが無い。APIの頃は、公開日とスコアが一度入ったCVEを二度と
読み直さなかったため、CNAがあとからスコアを直しても古い値が出続けていた
(2026-12-09に全件を読み直して比べたところ、表の6,301行のうち8行で
スコアまたはCVSSの版が古いままだった。例: CVE-2018-7602 は表示9.8、
レコードは8.1)。

**読み直しの判断:** 実行のたびに `deltaLog.json` を1回取得し(2026-12-09
時点でJSON約26MB、転送時はgzipで約1.6MB)、キャッシュにあるCVEのうち、
最後に読んだあとで履歴に載ったものだけを読み直す。「キャッシュ全体が
履歴のどの時点まで追いついているか」は `data/cvelist_sync.json` の
`synced_through` に記録する。この値は、読むべきものを全部読み終えた実行で
だけ先へ進む。

定期的な読み直しをやめて履歴だけに頼ってよいかは、2026-12-09に実データで
確かめた。読み直した6,335レコードのうち、レコード自身の更新時刻が履歴の
期間内(直近30日)だったものは339件あり、その全部が履歴に載っていた
(載っていないものは0件。CISAなどのADPによる追記も、レコード全体の
更新時刻に反映されていた)。

切り替え後のGitHub Actions上の実行でも確かめた。通常の実行で読む件数は
少なく、最初の定期実行2回は4件(2026-12-09)と41件(2026-12-10。
読み直し15件と、新しくカタログに載った26件)で、ビルド全体はどちらも
4秒だった。2回とも、その実行が見ていた履歴から割り出した「読むべきCVE」と、
実際に読まれたCVEが一致した。

- `raw.githubusercontent.com` は、ファイルが変わったあとも数分間は古い
  内容を返すことがある( `Cache-Control: max-age=300` )。そのため、
  読む直前1時間以内に履歴に載った変更は、次の実行でもう一度読み直す。
- 履歴が `synced_through` まで届かないとき(状態ファイルが無い、30日以上
  実行できなかった等)は、履歴で確かめられないCVEをすべて読み直す。
  途中で打ち切られても、読み終えた分は次回に読み直さない。ベクトルを
  持たない古い形式のキャッシュからの移行(2026-12-09に済んだ)も、この
  全件読み直しだった。キャッシュに持つ項目を増やしたとき(2026-12-10に、
  試行中の列のための題名・説明文・CWEを追加)も、その次の実行が同じ
  全件読み直しになる。
  全件読み直しの実測は2回(どちらも2026-12-09)。手元のPCでは全6,344件で
  約24分(1件あたり約0.23秒)、断られた応答は無かった。GitHub Actions上
  では、切り替え後の最初の実行で全6,345件を1回で読み終えた(EPSSの
  更新などを含むビルド全体で6分18秒、ログに断られた記録は無い)。
  確かめたのはそれぞれ1回だけで、いつも通るとは限らない。
- `deltaLog.json` を取得できなかった実行では、新規CVEの取得だけを行い、
  `synced_through` は進めない(次に取得できた実行で、その間の変更を
  まとめて拾う)。
- まだレコードが無いCVE(カタログ掲載がレコード公開より早いもの。Daysが
  マイナスになる行)は、公開されると履歴に「new」として載るので、上と
  同じ仕組みで拾われる。この場合だけは履歴に頼り切らないよう、番号が
  新しいものは6時間おき、古いものは7日おきにも確認し直す。
- いまはどのカタログにも載っていないがキャッシュに残っているCVEも、
  同じように読み直す( `synced_through` がキャッシュ全体についての記録
  なので、対象外の行を作らない)。

**制限と打ち切り:** 以前は「APIは未認証だと30秒に5リクエストまで」という
前提で1件ごとに6秒待っていたが、実際のAPIにその制限は無かった(応答
ヘッダーが示す上限は、全利用者共有で毎分25,000件。2026-12-08実測)。
現在は待ち時間を入れていない。一方GitHubは、未認証での
`raw.githubusercontent.com` からの取得に回数制限をかけている(2025-05-08の
changelog。上限の数字は公表されていない)。そこで、429/403が返ったら
1回だけ待って再試行し(最大120秒)、もう一度断られたらその回の読み取りを
打ち切って残りを次回に回す。読み取りに使う時間にも上限
( `CVE_METADATA_MAX_MINUTES` 、既定120分)がある。どちらで止まっても、
そこまでに読めた分は保存される。以前あった件数の上限
( `CVE_METADATA_MAX_PER_RUN` )と、CVE ServicesのAPIキー用のSecrets
( `CVE_API_KEY` / `CVE_API_ORG` / `CVE_API_USER` )は使わなくなった。

**Vendor/Productの取得元はVulnCheck KEV:** Vendor/Product列は、VulnCheck
KEVの各エントリが持つ `vendorProject` / `product` をそのまま表示する
(すでに取得している全件バックアップに含まれるので追加の通信は無い)。
VulnCheck KEVは和集合の99%以上を掲載しており、2026-11-13の実測では
5,899件中5,896件(CISA未掲載の4,120件に限っても4,117件)で両方が
埋まっていた。Vendorは1社1表記に揃っている(大文字小文字の揺れ0件)。
VulnCheckに掲載が無い、または値が空のCVE(2026-12-09のビルドでは
6,302件中2件)だけ、項目単位でcve.orgのCNAレコードの値にフォールバック
する。

cve.orgを主にしない理由は、CNAレコードの約4割が vendor/product を "n/a"
のままにしているため(特に担当CNAが具体的な報告元を持たず「mitre」が
汎用的に受け付けたレコードに多い)。2026-11まではこの穴をNVD
( `services.nvd.nist.gov` )のCPEデータで埋めていたが、廃止した。
理由は3つ: (1) cve.org由来とNVD由来で表記が混在し(Microsoft /
microsoft / Microsoft Corporation)、Vendorフィルタで取りこぼしが出ていた、
(2) NVD側のCPE付与が縮小傾向にある、(3) cve.orgへの7日ごとの再確認
("n/a" のVendor/ProductとCVSS欠落、あわせて約2,600件)が同じ日に集中し、
待ち時間だけで240分のタイムアウトを超えて、2026-11-05から自動更新が
毎回打ち切られていた(何も保存されないので次回も同じ件数になる)。
現在は、定期的な再確認そのものをやめ、レコードが更新されたときだけ
読み直している(前の節を参照)。読み取りに使う時間の上限
(`CVE_METADATA_MAX_MINUTES`、既定120分)は残してあり、上限に達したら
そこまでの結果を保存して公開まで進み、残りは次回の実行に回す
(初めて見るCVEを先に読む)。

注意点: CISA未掲載分のVulnCheckの値は半分ほどがCPE風の小文字表記
(`debian` / `debian_linux`)で、Productは1つの文字列にまとめられている
(cve.orgのように複数製品を列挙しない)。なお
`data/cve_metadata_cache.json` の古いエントリに残っていた、当時の表示値を
入れた `vendor` / `product` キーは、2026-12-09の全件読み直しですべて
消えた(読み直すときにエントリごと書き直すため)。

### EPSS(悪用予測スコア)

CVSS Score(とAV〜UI)の右にEPSS列がある(FIRST.org、`epss.empiricalsecurity.com/epss_scores-current.csv.gz`
のバルクCSVを1回取得し、和集合に該当するCVEだけを抽出)。EPSSは1日1回
(UTC 13:30頃)しか更新されないため、KEVカタログと違い**3時間おきには
再取得しない**。GitHub Actionsのスケジュールに専用のcronエントリ
(`30 14 * * *`、UTC 14:30 = FIRST.org更新の1時間後)を追加してあり、
このタイミング(または手動実行時)だけ `REFRESH_EPSS=true` として
`data/epss_cache.json` を更新する。それ以外の3時間おきの通常実行では
前回キャッシュされた値をそのまま使い回す。更新の回に取得できなかった
ときは、キャッシュの値のままビルドを続け、次の通常実行からも取得できる
まで取りに行く(「仕組み」の項を参照)。

表示は「45.2% <span style="opacity:.5">89th</span>」のように、EPSS
スコア(%表記)を主表示にし、パーセンタイル順位はCVSSの「v3.1」ヒントと
同じスタイルで補足情報として添える(別カラムにすると別指標に見えてしまう
ため)。EPSS値はFIRST.orgの該当CVE APIレスポンス(`api.first.org/data/v1/epss?cve=...`、
人間向けページが無いため生JSON)にリンクし、列見出し自体は
`first.org/epss/` にリンクする。

**変化トレンド:** EPSS単体の絶対値だけでなく、直近でどれだけ変化したかも
表示する(例: 「45.2% 89th ▲+12.3pp/7d」)。30日固定にすると、VulnCheck
などが公開から日が浅いうちにKEV掲載するケースで軒並み「変化なし表示」に
なってしまうため、**30日→7日→1日の順で、実際にそのCVEのスナップショットが
存在する最長の期間**を自動選択して主表示にする(ラベルで実際の期間を明示)。
他の期間の変化量はツールチップに表示。悪化(上昇)は赤、改善(下降)は緑。

過去分は `epss_scores-YYYY-MM-DD.csv.gz`(FIRST.orgが2021-04-14以降を
日付ごとに保持)を毎回その場で取得して差分計算するだけで、**自前では
履歴を一切保存しない**。そのためこの機能を追加してもリポジトリの
データ量は増えない。

## 仕組み

1. **`.github/workflows/kev-sync.yml`**(3時間おき、GitHub Actionsが自動実行)
   `scripts/build.py` が4カタログすべてを取得 → 全体の和集合を取り、
   未キャッシュのCVEと、レコードが更新されたCVEをcvelistV5から読んで
   補完 → 試行中の2列(Attack type / Affected if)を規則で付ける →
   各CVEについて
   4カタログ中もっとも早い掲載日を `active_since` として算出 →
   `docs/data/kevs.json` / `meta.json` を書き出し → 差分があればコミット
   (これがそのままGitHub Pagesの更新になる)。
   取得できないカタログがあっても、ビルドは止めない。そのカタログだけ
   前回のビルドの値をそのまま使い、取得できたカタログは更新する。取得元が
   再開すれば、次の実行で新しい値に置き換わる(戻すための操作は要らない)。
   引き継いでいる間、そのカタログに新しく載ったCVEは表に入らず、外れた
   CVEは残る。そこで、どのカタログが引き継ぎか( `carried_over` )と、
   その値をいつ取得したか( `fetched_at` )を `meta.json` に書き、画面右上の
   「last updated」の下に `CIRCL could not be fetched — showing it as of
   <時刻>` のように1行ずつ出す(引き継ぎが無いときは何も出ない)。
   Actionsの実行結果には警告が付き、ログには取得できなかった理由が1行出る
   (警告は誰でも読めるのでエラーの種類だけ。ログの文面からは、署名が
   入りうるURLの `?` 以降を落とす)。空の答えが返ったときも取得の失敗として
   扱う。EPSSも同じ扱いで、更新の回に取得できなければ手元のスコアを使い、
   取得できるまで毎回取りに行く。
   ビルドを止めるのは、4カタログが1つも取得できないときと、取得できな
   かったカタログの値が前回のデータに無いとき(初回など)だけで、どちらも
   既存の公開データは上書きしない。
   2026-12-10までは、1つでも取得に失敗するとビルド全体を中断していた。
   同日、CIRCL( `vulnerability.circl.lu` )に接続できず、CISAとENISAは
   取得できていたのに全体の更新が止まったため、いまの作りに変えた。
   スケジュールの設定は3時間おき(1日8回)とEPSS用の1回だが、GitHub
   Actionsの定期実行は遅れたり間引かれたりする。2026-11-12〜12-09の
   28日間で実際に走ったのは95回(1日2〜4回)で、2026-12-09から翌日に
   かけては約17時間あいた。定期実行によるEPSSの更新(1日1回の設定)も、
   2026-11-26〜12-09の14日間で12回だった。急ぐときはActionsタブから
   手動実行する。
2. **`docs/index.html`**(GitHub Pagesで配信)
   `kevs.json` / `meta.json` を取得してTabulator.jsに読み込ませる。
   フィルタ・ソートはすべてブラウザ側。バックエンドAPIは存在しない。

## セットアップ手順

1. このフォルダをGitHubに `kevs` という Public リポジトリとしてpush。
2. リポジトリの Settings → Secrets and variables → Actions で、以下を
   Secretとして登録する(**コード中には一切書かない**):
   - `VULNCHECK_API_KEY`
3. リポジトリの Settings → Pages で、Source を `Deploy from a branch`、
   Branch を `main` / `/docs` に設定。
4. Actions タブから `Update KEV data` を手動実行(workflow_dispatch)して
   初回データを生成・pushさせる。以降はスケジュール実行(3時間おき)に
   任せる。

## 各カタログ列の表示について

- CISA / ENISA / CIRCL は匿名で閲覧できる公開ページへのリンク
  (ENISAは `/vulnerability/{EUVD-ID}` 形式。実URLでHTTP 200を確認済みだが
  中身はReact SPAのためブラウザでの最終確認はしていない)。
- VulnCheck のリンク先(`console.vulncheck.com`)は無料アカウントでの
  ログインが必要。匿名の第三者はクリックしても中身を見られない点に注意
  (VulnCheck側にログイン不要の個別CVEページが存在しないための制約)。
