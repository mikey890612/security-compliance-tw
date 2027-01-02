# 更新紀錄

版本號以 `.claude-plugin/plugin.json` 為準。已安裝的版本看
`~/.security-compliance-tw/plugin/.claude-plugin/plugin.json`；
專案裡由 `sec-harden` 產生的規則檔，版本寫在標記區塊的第一行。

- **patch**（0.2.**x**）：修正文字、數字、連結，判定結果不變
- **minor**（0.**x**.0）：新增或更正 check、掃描器對照、skill 的流程——判定結果可能改變，建議更新
- **major**（**x**.0.0）：check-id 異動或移除——舊的 `findings.md`、`false-positives.md` 可能對不上

## 0.7.0（未發布）

**建議更新**：新增代理式 AI（Agent）審查清單，有 Agent／MCP／工具呼叫功能的專案請對照檢查。

- `sast-llm.md`：檔尾新增「代理式 AI 補充檢查」，逐項對照 OWASP Agentic Top 10（ASI01–ASI10）；
  另依 FBI FLASH-20261113-001（ARTEX）、Google GTIG AI Threat Tracker（2026-11-16）、
  CISA 等聯合指引〈Careful Adoption of Agentic AI Services〉（2026-05-01）補 LLMJacking、自動化 n-day、
  周邊系統與管理介面、AI 程式助手設定竄改、對外暴露的 Agent 主控台／MCP 端點等檢查。不新增 check-id，判定結果不變
- `mapping.md`：版本註記新增 ASI26，並新增「OWASP Agentic Top 10 對照」表（ASI ↔ LLM26 ↔ check ↔ 附表十）
- `scanners.md`：Checkmarx 補 Engine Pack 9.8.0.1001 新增的 OWASP Top 10 for LLM preset 與其涵蓋限制
- 2026-11-23 上游更新（不新增 check-id，判定結果不變）：`scanners.md` 補 CodeQL 2.27.5（2026-11-19）影響判讀的變更——
  `js/command-line-injection` 追蹤 `shell` 參數陣列、`isNaN(parseInt())` 與多行旗標正規表示式不再算消毒、
  Java 弱加密查詢不分大小寫、`java/ssrf`／`java/unvalidated-url-redirection` 認得主機名允許清單、MCP handler 參數成為 `ai` threat model 來源；
  `sast-injection.md`（INJ-002 補 CodeQL 列）、`sast-crypto.md`、`sast-request-abuse.md`、`sast-llm.md` 同步註記

- 2026-11-24 上游更新（不新增 check-id，判定結果不變）：`scanners.md` 補 Fortify SAST 26.4 與 26.4 Security Content Update——Go 新框架規則（gorilla/mux、Echo、Beego、chi、zap）、SQLAlchemy／HtmlSanitizer、新類別 `Dynamic Code Evaluation: Insecure String Transformation`（C#）、PQC 規則在 Java／JS 自動啟用與關閉屬性、`-regex-scan-minified`；`sast-crypto.md` 註記 PQC 報告項的判讀方式
- `sec-harden` 改為兩層結構，讓它能在每次一般開發任務常駐套用而不隨知識庫膨脹（判定結果不變，不新增 check-id）：
  `SKILL.md` 由 15KB 精簡為約 5KB，只留 ROOT 段落、12 條核心安全寫法與路由表，並明定「不要預先載入 reference，只讀符合當下改動的那一份」；
  description 改為「新增或修改任何程式碼都套用」，保留掃描器關鍵字；
  原「直接使用模式」細節、安裝模式、產出內容的硬性要求、與 sec-audit 的關係、行動專案的產出邊界與原 description 的情境細項，
  原文移至新檔 `references/harden-guide.md`；`references/README.md`、README、`docs/usage/sec-harden.md` 同步

- 2026-11-25 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 NYDFS ARTEX 警示（2026-11-21）、
  瑞士 NCSC AI 代理攻擊案例（2026-11-24）與 OWASP〈Securing Agentic Applications V2〉（2026-11-10），新增「自動化攻擊的偵測訊號」與
  「預設與易猜密碼」兩項，並把 ASI10 列的相關 check 由 SAST-LOG-002（敏感資訊寫入日誌）更正為 SAST-LOG-003（缺少必要的稽核事件記錄）；`scanners.md` 補 Checkmarx EP 9.8.0.1001／1002 升版後結果增減與行號變動、CodeQL 2.27.6（僅更新內附 JDK，查詢不變）

- 2026-11-26 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入英國 NCSC
  〈Familiar weaknesses, exploited faster〉（2026-11-24）——對外錯誤訊息最小化（SAST-ERR-001）、以帳號／token／工作階段而非 IP 限流、
  bot challenge 須在 API 端強制（SAST-API-004）、代理式流量的偵測訊號（SAST-LOG-003）；
  `controls-mas-v4.md` 更正 MASVS 版本註記為 v2.1.0（原誤記「仍為 v2.0.0」）

- 2026-11-27 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 Microsoft Threat Intelligence
  ARTEX 分析（2026-11-25）——JS bundle／source map／API 文件洩漏路由、未簽章權杖與 OAuth 回呼竄改、帳號復原流程限流、
  `.env` 與公開程式碼庫中的秘密、對外服務出站限制、以行為而非 IP／UA 偵測；另加入德國 BSI（2026-11-26）與義大利 ACN（2026-11-23）
  關於開放權重模型降低攻擊成本與跨來源關聯偵測的提醒

- 2026-11-30 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入荷蘭 NCSC CTI 報告
  〈AI-gestuurde frameworks voor offensieve doeleinden〉（2026-11-27，TLP:CLEAR）——ARTEX 類框架受測：DVWA 驗證繞過與頁面置換約 1 分鐘、成本不到 €0.20，有漏洞的 GitLab CE 遠端程式碼執行與置換約 35 分鐘、約 €2；建議縮小對外暴露面、移除非必要公開 API 與秘密、盡快修補、最小權限加多因子、集中並關聯日誌，並對異常快速或平行活動告警
- 2026-12-01 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入美國 CISA Alert〈Defending Against Malicious Use of Agentic Offensive Frameworks〉（2026-11-30）——AOF（ARTEX、Cairn、PentAGI、HexStrike、Cyber Strike AI）放大攻擊速度與規模；補服務帳號最小權限、日誌送獨立 SIEM 防竄改、出站流量基線、AOF 事件應變劇本與鑑識保全
- 2026-12-02 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 Netskope Threat Labs〈Detecting ARTEX: Hunt the Behavior, Not the Tool〉（2026-12-01）——ARTEX 除預設值外無可靠工具特徵，應縮小對外暴露面並以行為偵測為主；補預設 User-Agent（`artex-enrich/*`、`norma/*`、`artex-selfupdate`）、`X-ARTX-KEY` 標頭與 `artex-` 前綴任務／帳號名，以及非人類身分盤點與秘密輪替；某 fork 內建 PHP2Shell skill
- 2026-12-03 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 ARTEX 安全公告 GHSA-9fqx-7xv3-gj58（2026-12-01，Critical，≤0.7.0）——被掃描網站內嵌提示即可讓 Agent 執行 shell 指令；補「不可信標記不等於隔離」、核准閘門預設拒絕、任務與租戶間執行環境隔離（不共用可寫 HOME）、對話紀錄不得全域可讀或含明文憑證
- 2026-12-06 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 FBI IC3 PSA I-120526-PSA（2026-12-05）——更新 ARTEX 與其他 Super Intelligence 代理式攻擊的 TTPs／行為指標（短時間大量突發流量、快速連續呼叫 API、User-Agent 或檔名含 `artex`、偽裝成 `authorized`／`security-scan`），以及限流、稽核事件、錯誤訊息最小化與內部 AI 工具須人工確認高影響動作等審查點
- 2026-12-15 上游更新（不新增 check-id，判定結果不變）：`scanners.md` 補 CodeQL 2.27.7（2026-12-14）——查詢無變動；修補 GHSA-xxjw-29hm-5vc9／CVE-2026-149184（High 8.2，build tracing 檔與日誌寫入 registry／外部儲存庫憑證），曾保存或分享 CodeQL 資料庫、日誌者建議輪替 token；`--*-auth-stdin` 不再接受命令列值（CI 腳本破壞性變更）
- 2026-12-17 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 ARTEX 0.7.2 安全公告批次（2026-12-14，27 則，含 Critical GHSA-cwmr-cqr4-9f2p：SDK 自動加入的 Monitor 工具繞過沙箱，0.7.1 修補不完整）——SDK 內建／背景工具須納入白名單、路徑檢查與開啟原子化、出站預設拒絕、擷取資料檔案權限；以及 SafeDep〈ARTEX in the Wild〉（2026-12-16）Agent 以竊得的維護者權限推送 GitHub Actions workflow，經 `secrets: inherit` 與 self-hosted runner 竊取 CI 秘密——分支保護與簽章、秘密最小化與 OIDC、self-hosted runner 管控、憑證外洩後輪替
- 2026-12-23 上游更新（不新增 check-id，判定結果不變）：`sast-llm.md` 代理式 AI 補充檢查加入 AWS Security Blog（2026-12-18）ARTEX 偵測與防護指引——移除長效金鑰、強制 IMDSv2 與限制憑證來源、出站預設拒絕與端點盤點、AI 服務管控與外洩後全面輪替；以及 Palo Alto Unit 42〈ARTEX Agent Prompts and Attacks〉（2026-12-21）——自架 LLM 推論端點（如 Ollama）網路隔離與驗證、未驗證轉址與金流私鑰保護、避免只靠關鍵字過濾擋 SQL 注入
- 2026-12-28 上游更新（不新增 check-id，判定結果不變）：`controls-appendix10.md` 4.7.1 後補數位發展部資通安全署
  〈各機關基於風險導向之弱點處置期限評估指引〉（2026-11-06 訂定）——四項評估指標（曝露於公眾網路含反向代理／NAT／Port Forwarding 後方、
  已知被利用、能否自動化利用、技術影響程度）、類型 1～16 對應的 3 天／14 天／60 天／待下次系統更新處置期限，以及無法立即修補時的緩解或補償性控制措施；
  `sast-llm.md` 代理式 AI 補充檢查加入 CISA 等聯合指引〈Careful Adoption of Agentic AI Services〉修訂版（2026-12-11）——harness 為安全關鍵元件、
  代管服務商列為安全關鍵依賴、漸進部署與 harness 活動監控；SOCRadar〈ARTEX Agents Against U.S. Government Networks〉（2026-12-23）——
  自助註冊身分查核、管理員／角色／對外 Webhook 告警、開發與預發布環境比照正式環境驗證、任務編號與 User-Agent 獵捕指標；
  VulnCheck 誘捕觀察（i10X 2026-12-25 整理）——Ray、Langflow、LiteLLM 等 AI 平台移出公網、修補已知漏洞、異常工作提交即輪替 LLM API 金鑰；
  NebuSec／Baldur Security 陷阱測試（Kyberkit 2026-12-01 整理）——誘捕機制早期偵測、禁止自行反擊、自建測試代理以一次性沙箱隔離並在模型外強制範圍控管
- 2026-12-29 上游更新（不新增 check-id，判定結果不變）：`mapping.md` 新增「資安署 115 年政府網路攻防演練常見五大風險」對照表——
  資安署 2026-12-28 公布演練結果（72 個機關與關基提供者，含 IoT，近 400 個潛在弱點），依 OWASP Top 10 歸納無效的存取控管 23%、
  驗證機制失效 21%、不安全的組態設定 20%、注入攻擊 17%、軟體供應鏈失效 13%；逐類對照弱點態樣、優先檢查的 check 與附表十條號
- 2026-12-31 上游更新（不新增 check-id，判定結果不變）：依數發部 MyData 資安事件（2026-12-29 發布、2026-12-30 更新），
  `sast-api-authz.md` SAST-API-003 補服務間／後端 API 獨立驗證與零信任資料傳遞；`sast-request-abuse.md` 補低頻分散讀取的累計量、
  異常告警與讀取上限；`sast-llm.md` 代理式 AI 補充檢查補 AI 自動化尋找驗證繞過與多工具交叉審查；
  `scanners.md` 補多工具互補的判讀原則，以及 CodeQL Action v4（Node.js 24）與 v3 停用的遷移注意事項

## 0.6.0（未發布）

**建議更新**：附表十 115 年修正後，勾稽表的分級與條目用語改變；新增 agentic AI 受控測試計畫模板。

- 2026-11-20 上游更新（不新增 check-id，判定結果不變）：
  `mapping.md` 新增 OWASP MASWE 類別對照（MASWE-0001–0078 ↔ `mast-*` 檔）；
  `evidence-mas-process.md` 新增 MAS 2026-11-03 送審前自我檢核清單的文件一致性提醒；
  `sast-dependencies.md` 補資安署 2026-11-06 弱點處置期限指引與 11-11 AI 網攻呼籲的 72 小時修補時限（列待使用者執行）；
  `sast-api-authz.md` 補高權限 API 大量擷取個資的情資註記；
  `scanners.md` 補 CodeQL 2.27.4 移除 CWE-730 標籤的影響
- **新增** `references/templates/agentic-pentest-plan.md`：對照 ARTEX 類 agentic AI 滲透框架的受控防守驗證作業規範模板（授權／白名單、隔離等級、可稽核工具、開發期 checklist）。不含 exploit／PoC／操作說明；真實資產與弱點基線不得填入公開副本
- `references/README.md`：導覽表新增上述模板列

- **附表十依 115 年 1 月 7 日修正（數授資法字第 1145000416 號）更新** `controls-appendix10.md`：
  構面 4.2 改稱「事件日誌與可歸責性」，子項「稽核」用語改為「日誌」；
  普級新增帳號管理機制、逾期臨時／緊急帳號刪除或禁用、閒置帳號禁用、定期審核帳號；
  中級起新增定義閒置時間並逾時自動登出；日誌至少保存六個月；時鐘定期與基準時間源同步；
  日誌完整性（雜湊）改為中級起、異地實體備份改為高級；另補最小權限、遠端存取控制點、
  最大可容忍中斷時間、第三方元件識別、伺服器端輸入檢查等新增項（應於 117 年 1 月 7 日前完成）。條號不變
- `mapping.md`：附表十七大類表同步新構面名稱；**OWASP Top 10:2025 改註為已定稿**；
  新增 OWASP GenAI LLM Top 10 **2026**（2026-08-04）與 2025 的換算表，LLM25 欄保留以相容舊報告
- `sast-llm.md`：註明 2026 對應編號（LLM-002 → LLM10、LLM-003 → LLM03、LLM-004 → LLM08 Hidden Context Exposure）
- `sast-logging.md`：補註保存期限與校時屬部署設定，需人工確認
- `controls-mas-v4.md`：記錄檢測基準 V4.0 2026-07-20 勘誤（3.45 術語 AAID／IDFA，條目不變）與 MASTG v2.0.0
- README：LLM Top 10 版本與 Top 10:2025 定稿狀態
- **新增選用的源碼深度稽核方法**（改寫自 Cloudflare security-audit-skill，MIT）：
  `deep-audit.md`（指引模式與完整稽核模式；偵察與覆蓋帳本 → 分波獵洞與覆蓋檢查 → 獨立驗證 →
  `findings.json` → 獨立複核 → 目標中立報告；`confirmed`／`needs_validation`／`rejected` 的證據要件、嚴重度錨點、
  換算回四類）、`deep-audit-safety.md`（沙箱四項控制、禁止事項、證據保留）、`deep-audit-hunting.md`（各領域攻擊類別，
  對照既有 check）、`deep-audit-ai.md`（AI／LLM／代理攻擊類別，對照 LLM26 與 OWASP Agentic Top 10 2026）。
  `sec-audit` 只在使用者明確要求時才讀；**模式 1／2 與四類判定不變**。授權聲明見 `THIRD_PARTY_NOTICES.md`

## 0.5.0（2026-09-24）

**建議更新**：0.4.0 的 Open Redirect「過關寫法」在 Go 與 JS 可以被繞過——照抄過的專案要改。

- **`SAST-REDIRECT-001` 過關寫法修正**：0.4.0 的 Go 與 JS `safeNext` 檢查原始輸入，
  送出的卻是正規化或重新編碼後的字串——Go 的 `/%2Fevil.example/{`、JS 的 `/.//evil.example`
  都會變成 `//evil.example`。三種語言改成檢查最後要送出的字串，經真的框架與瀏覽器 URL 規則實測，
  20 個繞過輸入 0 項離站。fixture `testdata/sample-untrusted-data/fixed.*` 同步修正
- **`SAST-AUTH-001`（硬編碼憑證）搬到新檔 `sast-secrets.md`，一律載入**：它原本在只有登入功能時才載入的
  `sast-session-auth.md`，沒有登入的批次作業或公開 API 會整則漏查。check-id 不變
- `sast-crypto` 另在將面對弱點掃描時載入（`SAST-CRYPTO-004` 會被 Nessus／AWVS 標）
- `DAST-HDR-002`：對外服務只有 HTTP 仍是真漏洞（0.4.0 誤列為不適用）；`DAST-TLS-001` 補上
  「傳輸身分鑑別資訊卻完全沒有 TLS」這一條
- `SAST-ERR-001`：前端錯誤的真漏洞、改寫即過、誤判三條不再重疊——自家程式改寫即過，第三方套件誤判
- `SAST-ERR-003`：Go 只漏 panic 路徑的釋放，讀取端與寫入端一律改寫即過
- `SAST-INJ-006`：補上 PyYAML 5.4 之前的 `FullLoader`／`full_load`、5.1 之前未指定 `Loader` 的 `yaml.load`；
  JS 過關寫法註明須 js-yaml ≥ 4
- `SAST-DEP-001`：CDN 網址已鎖版本的不算「無從評估」；lockfile 範例改成含間接相依的完整鎖定
- `findings.md` 的「待使用者執行」在勾稽表一律標「非程式碼可判定」，不可因同項目其他 check 通過就標符合
- **補記 0.4.0 的行為改變**：刪除「刻意放寬分級之處」後，`SAST-CRYPTO-003`（弱亂數）依主表的 4.4.2
  成為中、高級的查檢表必查項，真漏洞會排 P0、並進入正式勾稽表的 4.4.2 列。0.4.0 的更新紀錄漏寫了這一點
- 驗證器：前提特性由 `profile.md` 的條件推導，不再寫死檔名；「且」組合的條件不算涵蓋分級；
  掃描器表要求的載入（將面對 SAST／DAST）納入檢查；「（內文）」列比內文分級；
  `sec-audit` 涵蓋範圍表必須逐字對上 `profile.md` 且每個檔都有一列。單元測試 83 → 89
- `examples/` 中依賴判定規則的五份範例標註「以 0.4.0 之前的規則產生，只供參考格式」
- 依第六次盲測（標準答案 8／8）補上規則：「待使用者執行」的界線——程式碼看得出缺陷就照程式碼判，
  看不出缺陷、判定取決於 repo 以外的事實才列待執行；代理錯誤頁看不到時，第三方前端錯誤外洩先列待執行；
  `partial` 列的等級不參與優先序；`findings.md` 末另列誤判一節；預期掃描器規則欄只寫將面對的工具

## 0.4.0（2026-09-24）

**建議更新**：`sec-audit` 載入的 check 變多——普級、無個資或內部系統的專案，
`findings.md` 會多出之前整類漏查的項目；另新增 5 則 check。

- 載入規則改由分級欄推導。`sast-authz`、`sast-logging`、`dast-tls-cookie`、`dast-info-leak`
  改為**一律載入**：這四檔都含普級必查的項目，之前只在中級、有個資或對外服務時才載入
- `sast-crypto` 另在將面對 SAST 時載入；`dast-headers` 改為分級 ≥ 中、對外服務或將面對弱點掃描時載入。
  第 3 題答「不知道」視為各類掃描器都會面對
- 新增「逐則決定要不要查」：本分級沒要求、但使用者將面對的掃描器會標的 check 照樣查；
  兩者皆否才歸不適用
- `mapping.md` 的分級欄一律照附表十原文，刪除「刻意放寬分級之處」：`SAST-CRYPTO-001` 回到只有高、
  `SAST-LLM-003` 回到中高。該節與主表不一致，會讓 `SAST-LLM-002`（LLM 輸出造成的 SQL 注入）
  被排成 P1；P0 規則的例外子句一併刪除
- 驗證器新增三項交叉檢查：分級欄不得比附表十寬、載入表與分級欄一致、
  `sec-audit` 涵蓋範圍表與載入表一致
- 新增 5 則 check（90 → 95）：`SAST-INJ-005` XML 外部實體、`SAST-INJ-006` 不安全的反序列化、
  `SAST-INJ-007` HTTP 標頭注入、`SAST-REDIRECT-001` Open Redirect，以及新檔 `sast-dependencies.md` 的
  `SAST-DEP-001` 已知漏洞元件（附表十 4.5.5，普中高必查，一律載入）
- 新 check 的開源對照在新 fixture `testdata/sample-untrusted-data/` 實跑，12 列標 `verified`。
  實測發現 lxml 的 `resolve_entities=True`（真正會解析外部實體）bandit 與 semgrep 都不標，
  它們反而標新版 Python 已安全的 `xml.etree`——判定準則照實際解析器設定寫
- `SAST-DEP-001` 不憑記憶判定版本漏洞：模式 1 只盤點元件，`findings.md` 開頭新增「待使用者執行」，
  列出 `npm audit`／`pip-audit`／`govulncheck` 指令，使用者提供輸出後再判定
- 依第五次盲測修正：`4.5.3.4`（HTTP 安全標頭）在 `mapping.md` 標「（內文）」——查檢表沒有這一列，
  不觸發 P0 第 ① 條，勾稽表也比照查檢表外；前端顯示的錯誤只來自瀏覽器 API 時改判改寫即過；
  Go 只漏 panic 路徑的資源釋放改判改寫即過；`DAST-HDR-002` 涵蓋內網 HTTPS；
  TLS 在 repo 以外終結時列「待使用者執行」

## 0.3.0（2026-09-24）

**建議更新**：`sec-audit` 的判定分類與優先序改變，`findings.md` 的排序會不同。

- 判定固定為四類：**真漏洞／改寫即過／誤判／不適用**。新增的「改寫即過」收納
  「實質安全、但寫法會被標」的項目（例如 `_ = f.Close()`、非安全用途的 md5），
  排 P2，不再和真漏洞擠在一起
- 優先序改排「不修會不會被驗收退件」：P0＝真漏洞，且查檢表必查（本分級標 ◎）或
  掃描器確定會標 Critical／High；P1＝其他真漏洞；P2＝改寫即過。
  **沒有授權檢查這類掃描器不會標的真漏洞照樣排 P0**，不再列為「表外」。
  知識庫裡未校準的掃描器等級（`unverified`）不再拿來排序
- check 檔的判定用詞統一：「真問題」「真缺口」改為「真漏洞」，「可接受」依語意改為
  「通過」（20 處）、「不適用」或「誤判」（各 1 處）
- 查檢表模板：判定為「誤判」或「改寫即過」的 check 視為通過，改寫即過要在佐證欄註明
- 載入規則：程式碼看得出來的特性以較寬的一方為準（例如使用者沒勾 API，但有回 JSON 的端點就載入
  `sast-api-authz`，並在 findings 開頭寫明）；面對商用 SAST 一律載入 `dast-tls-cookie`（Cookie 屬性
  寫在原始碼裡）；技術棧也看實際存在的原始檔；登入判定不再把 CSRF token 這類 cookie 算進去
- 預設掃描由第三方執行：註冊 cleanse rule、調規則這類需要改掃描設定的處置一律標「選配」，
  主路徑改為程式碼照改、仍被標就走誤判佐證（附實際輸出樣本）
- P0 的「查檢表必查」以附表十原文分級為準——`mapping.md` 為了載入而刻意放寬的分級不算
- SAST-AUTHZ-001：完全沒有身分鑑別的系統同樣歸本則；第三方套件的發現如何歸入四類寫進 `sec-audit`
- 「已知風險接受」（例如對方系統只收 MD5）明定為真漏洞的一種處置，記在 `false-positives.md` 的獨立段落，
  不與誤判混在一起；第三方套件的發現若風險已被消除，直接判誤判
- 修補若會新增機制（例如補上登入），修完要重跑模式 1

維護者：驗證器擋下 check 檔中的舊判定用詞。

## 0.2.0（2026-09-24）

**建議更新**：`sec-audit` 判讀 Fortify 報告的結果會不同。

- `sec-audit`：Fortify 對照依一份真實專案的報告校準。檔案上傳的規則名更正為
  `Often Misused: File Upload`——**舊版會把這類發現誤報成「本知識庫尚未涵蓋」**。
  等級改用實測值，多數比舊版低
- `sec-audit` 模式 2：依規則名稱分組判讀、用含子類別的全名反查、優先序以報告上的等級為準、
  第三方套件（`vendor/`）的發現另行處置
- `sec-audit`：誤判的判定從「三要件同時成立」改為兩點——**風險已被消除**（來源不可控、
  路徑上有消毒、或控制存在於工具看不到的地方，三者任一）＋**有具體佐證**。舊寫法連
  「來源是常數」「框架自動跳脫」這類 check 本身判為誤判的情況也擋下，不同次執行的判斷會不一致
- `sec-harden`：寫 Android／iOS 程式時會觸發；行動端先用速查，速查沒涵蓋的情境才讀完整 check
- 專案規則檔（`AGENTS.md`、Cursor `.mdc` 等）的標記帶版本號，可比對專案是否需要重裝
- 新增 `./install.sh --check [專案目錄]`：比對已安裝、本機 clone、GitHub 的版本，列出各版變更；安裝超過 30 天沒檢查時，三支 skill 會在回覆開頭提醒一句
- 三支 skill 找不到知識庫時會停下來，請使用者執行 `install.sh`，不再憑印象作答
- 修正安裝後會失效的文件連結，以及多處過期的則數與條數

維護者：`tools/validate_kb.py` 新增文件數字、路徑、check 檔登錄、ROOT 段落、
版本與本檔的一致性檢查；新增 `testdata/sample-go-web` 與盲測紀錄
（`testdata/blind-tests/`：模式 1 預判命中 2／8 → 8／8）；CI。

## 0.1.0（2026-09-07）

版本號在此之前未維護，以 2026-09-07 的 main 為基準：知識庫 90 則 check
（伺服器與 Web、行動端、MDM），三支 skill 與一鍵安裝。
