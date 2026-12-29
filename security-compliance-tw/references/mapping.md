# check-id 對照表

本檔是 check-id 與各風險清單編號的**唯一**對照來源。
`checks/` 內不得出現任何法規或 OWASP 編號。

- 分級欄（普 / 中 / 高）**一律照附表十原文**標記 ◎，不為了載入或掃描器而放寬。
  掃描器不看分級照樣會標的情況，由 `profile.md` 的「逐則決定要不要查」處理——
  兩件事分開，這一欄才只有一個意思：查檢表在這個分級要不要查。
  附表十欄為「—（查檢表外）」的 check，分級欄是本專案訂的適用範圍
- 附表十欄標「（內文）」者（`4.5.3.4`），該項收錄於指引內文、**查檢表未收錄**——
  人工審查拿的查檢表上沒有這一列，勾稽表與優先序都比照「查檢表外」處理
- 附表十欄標「—（查檢表外）」者，表示該項目由本專案依 OWASP 等國際清單補充，
  不在附表十查檢表的收錄範圍內，但掃描器會標記
- **`MAS` 欄**為《行動應用 App 基本資安檢測基準》V4.0 的條號，
  **一律加 `MAS ` 前綴**——檢測基準與附表十的條號會字面撞車（兩者都有 `4.1.1`），
  不加前綴會讓稽核人員對錯表。條號全文見 `controls-mas-v4.md`

本檔共三張表：**Web**（`SAST-*` / `DAST-*`）、**行動端**（`MAST-*`）、
**MDM**（`MDM-*`，規格外的延伸）。三者對映的清單不同，混在一張表會產生大量噪音欄位。

> ⚠ **Web 表的 `MAS 4.2.2.1.2` 只提供檢測發現，不等於該項「符合」。**
> 該條要求的是「WebView 所連網域**應執行**安全檢測」——檢測有沒有真的被執行
> 是流程事實，不是程式碼事實，而本專案明文不執行任何掃描工具。
> 產出勾稽表時該項標「非程式碼可判定，需人工確認」，
> 把 `DAST-*` 的判定結果列為佐證，**不可據以直接標「符合」**。

| check-id | 附表十 | MAS | 普 | 中 | 高 | Web21 | Web25 | API23 | LLM25 | CWE |
|---|---|---|---|---|---|---|---|---|---|---|
| SAST-INJ-001 | 4.5.3.1 | — | ◎ | ◎ | ◎ | A03 | A05 | — | LLM05 | CWE-89 |
| SAST-INJ-002 | 4.5.3.1 | — | ◎ | ◎ | ◎ | A03 | A05 | — | LLM05 | CWE-78 |
| SAST-INJ-003 | 4.1 | — | ◎ | ◎ | ◎ | A01 | A01 | — | — | CWE-22 |
| SAST-INJ-004 | 4.5.3.1 | — | ◎ | ◎ | ◎ | A03 | A05 | — | LLM05 | CWE-79 |
| SAST-INJ-005 | —（查檢表外） | — | ◎ | ◎ | ◎ | A05 | A02 | — | — | CWE-611 |
| SAST-INJ-006 | —（查檢表外） | — | ◎ | ◎ | ◎ | A08 | A08 | — | — | CWE-502 |
| SAST-INJ-007 | —（查檢表外） | — | ◎ | ◎ | ◎ | A03 | A05 | — | — | CWE-113 |
| SAST-CSRF-001 | 4.5.3.1 | — | ◎ | ◎ | ◎ | A01 | A01 | — | — | CWE-352 |
| SAST-SSRF-001 | —（查檢表外） | — | ◎ | ◎ | ◎ | A10 | A10 | — | — | CWE-918 |
| SAST-UPLOAD-001 | —（查檢表外） | — | ◎ | ◎ | ◎ | A04 | A04 | — | — | CWE-434 |
| SAST-REDIRECT-001 | —（查檢表外） | — | ◎ | ◎ | ◎ | A01 | A01 | — | — | CWE-601 |
| SAST-DEP-001 | 4.5.5 | — | ◎ | ◎ | ◎ | A06 | A03 | — | — | CWE-1395 |
| DAST-HDR-001 | 4.5.3.4（內文） | MAS 4.2.2.1.2 |  | ◎ | ◎ | A05 | A02 | API8 | — | CWE-693 |
| DAST-HDR-002 | 4.5.3.4（內文） | MAS 4.2.2.1.2 |  | ◎ | ◎ | A05 | A02 | API8 | — | CWE-319 |
| DAST-HDR-003 | 4.5.3.4（內文） | MAS 4.2.2.1.2 |  | ◎ | ◎ | A05 | A02 | API8 | — | CWE-1021 |
| SAST-AUTHZ-001 | 4.1.3 | — | ◎ | ◎ | ◎ | A01 | A01 | API5 | — | CWE-862 |
| SAST-AUTHZ-002 | 4.1.3 | — | ◎ | ◎ | ◎ | A01 | A01 | API1 | — | CWE-639 |
| SAST-AUTHZ-003 | 4.1.2 | — |  | ◎ | ◎ | A01 | A01 | API5 | — | CWE-285 |
| SAST-AUTHZ-004 | 4.1.2 | — |  | ◎ | ◎ | A05 | A02 | API8 | LLM06 | CWE-250 |
| DAST-COOKIE-001 | 4.4.2 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A02 | A04 | API8 | — | CWE-614 |
| DAST-COOKIE-002 | —（查檢表外） | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A05 | A02 | API8 | — | CWE-1004 |
| DAST-COOKIE-003 | 4.5.3.1 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A01 | A01 | API8 | — | CWE-1275 |
| DAST-TLS-001 | 4.6.1 | MAS 4.2.2.1.2 |  | ◎ | ◎ | A02 | A04 | API8 | — | CWE-327 |
| SAST-AUTH-001 | 4.5.5 | — | ◎ | ◎ | ◎ | A07 | A07 | API2 | LLM07 | CWE-798 |
| SAST-AUTH-002 | 4.1.1 | — | ◎ | ◎ | ◎ | A07 | A07 | API2 | — | CWE-384 |
| SAST-AUTH-003 | 4.1.1 | — | ◎ | ◎ | ◎ | A07 | A07 | API2 | — | CWE-613 |
| SAST-AUTH-004 | 4.4.2 | — | ◎ | ◎ | ◎ | A07 | A07 | API2 | — | CWE-307 |
| SAST-CRYPTO-001 | 4.6.1 | — |  |  | ◎ | A02 | A04 | — | — | CWE-327 |
| SAST-CRYPTO-002 | 4.4.4 | — |  | ◎ | ◎ | A02 | A04 | — | — | CWE-916 |
| SAST-CRYPTO-003 | 4.4.2 | — |  | ◎ | ◎ | A02 | A04 | — | — | CWE-338 |
| SAST-CRYPTO-004 | 4.6.1 | — |  | ◎ | ◎ | A02 | A04 | API8 | — | CWE-295 |
| SAST-LOG-001 | 4.2.2 | — | ◎ | ◎ | ◎ | A09 | A09 | — | — | CWE-117 |
| SAST-LOG-002 | 4.2.6 | — | ◎ | ◎ | ◎ | A09 | A09 | — | LLM02 | CWE-532 |
| SAST-LOG-003 | 4.2.1 | — | ◎ | ◎ | ◎ | A09 | A09 | — | — | CWE-778 |
| SAST-LOG-004 | 4.2.6 | — | ◎ | ◎ | ◎ | A09 | A09 | — | — | CWE-732 |
| SAST-ERR-001 | 4.5.3.2 | — | ◎ | ◎ | ◎ | A05 | A10 | — | — | CWE-209 |
| SAST-ERR-002 | 4.5.3.2 | — | ◎ | ◎ | ◎ | A05 | A10 | — | — | CWE-252 |
| SAST-ERR-003 | 4.5.3.2 | — | ◎ | ◎ | ◎ | A05 | A10 | — | — | CWE-772 |
| SAST-ERR-004 | 4.5.3.2 | — | ◎ | ◎ | ◎ | A05 | A10 | — | — | CWE-396 |
| SAST-API-001 | —（查檢表外） | — |  | ◎ | ◎ | A01 | A01 | API1 | — | CWE-639 |
| SAST-API-002 | —（查檢表外） | — |  | ◎ | ◎ | A01 | A01 | API3 | — | CWE-915 |
| SAST-API-003 | 4.1.3 | — | ◎ | ◎ | ◎ | A01 | A01 | API5 | — | CWE-285 |
| SAST-API-004 | —（查檢表外） | — |  | ◎ | ◎ | — | — | API4 | LLM10 | CWE-770 |
| SAST-LLM-001 | —（查檢表外） | — | ◎ | ◎ | ◎ | — | — | — | LLM01 | CWE-1427 |
| SAST-LLM-002 | 4.5.3.1 | — | ◎ | ◎ | ◎ | A03 | A05 | — | LLM05 | CWE-94 |
| SAST-LLM-003 | 4.1.2 | — |  | ◎ | ◎ | A01 | A01 | API5 | LLM06 | CWE-250 |
| SAST-LLM-004 | —（查檢表外） | — | ◎ | ◎ | ◎ | — | — | — | LLM07 | CWE-798 |
| DAST-LEAK-001 | 4.5.3.2 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A05 | A02 | API8 | — | CWE-209 |
| DAST-LEAK-002 | 4.5.5 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A05 | A02 | API8 | — | CWE-548 |
| DAST-LEAK-003 | 4.5.5 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A05 | A02 | API8 | — | CWE-200 |
| DAST-LEAK-004 | 4.5.5 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ | A05 | A02 | API9 | — | CWE-530 |

## 4.5.3 開發階段的條目層級對照

附表十查檢表在 4.5.3 底下有 **6 個獨立條目**，但本表的子碼只有 `.1` `.2` `.4` 三種。
產出勾稽表時若只看子碼，無法決定某個 check 對應到哪一條，不同人會拆出不同答案。
**逐條對應以本表為準：**

條目文字與 `controls-appendix10.md` **逐字一致**，可直接用於比對。

| 查檢表條目 | 適用分級 | 對應 check-id |
|---|---|---|
| 具有防範 SQL 命令注入攻擊(SQL Injection)之措施 | 普中高 | `SAST-INJ-001`、`SAST-LLM-002` |
| 具有防範跨站腳本攻擊(XSS)之措施 | 普中高 | `SAST-INJ-004` |
| 具有防範跨站請求偽造(CSRF)攻擊之措施 | 普中高 | `SAST-CSRF-001`、`DAST-COOKIE-003` |
| 發生錯誤時，使用者頁面僅顯示簡短錯誤訊息及代碼，不包含詳細的錯誤訊息 | 普中高 | `SAST-ERR-001`、`DAST-LEAK-001` |
| 所有功能皆進行錯誤及例外處理，並確保將資源正確釋放 | 普中高 | `SAST-ERR-002`、`SAST-ERR-003`、`SAST-ERR-004` |
| 具備系統嚴重錯誤之通知機制(例如電子郵件或簡訊) | **高** | **無對應 check**——本知識庫未涵蓋，勾稽表標「非程式碼可判定」 |

另外兩項不在查檢表中：

| 項目 | 對應 check-id | 說明 |
|---|---|---|
| HTTP 安全標頭（4.5.3.4） | `DAST-HDR-001~003` | 指引內文收錄，查檢表未收錄。見 `controls-appendix10.md` 的「內文與查檢表的收錄範圍」 |
| OS 命令注入 | `SAST-INJ-002` | 查檢表的開發階段收錄 SQL／XSS／CSRF 三種注入。OS 命令注入由本專案補充。**掃描器一律標 Critical，務必修**，勾稽表列入「查檢表外的掃描項目」區段 |

## 版本註記

- **Web21** = OWASP Top 10:2021。指引 V3.2 的對應版本，法遵稽核以此為準。
- **Web25** = OWASP Top 10:2025（已定稿發布）。
  SSRF 已併入 A01，注入降至 A05，新增供應鏈（A03）與例外處理（A10）。
- **API23** = OWASP API Security Top 10:2023。
- **LLM25** = OWASP Top 10 for LLM Applications:2025。欄位保留以相容舊的 `findings.md` 與勾稽表。
- **LLM26** = OWASP GenAI LLM Top 10 2026（2026-08-04 發布），**目前版本**。新產出的報告請用下表換算為 2026 編號：

| LLM25 | 2025 名稱 | LLM26 | 2026 名稱 | 本知識庫的 check |
|---|---|---|---|---|
| LLM01 | Prompt Injection | LLM01 | Prompt Injection | SAST-LLM-001 |
| LLM02 | Sensitive Information Disclosure | LLM02 | Sensitive Information Disclosure | SAST-LOG-002 |
| LLM03 | Supply Chain | LLM04 | Supply Chain | — |
| LLM04 | Data and Model Poisoning | LLM05 | Data and Model Poisoning | — |
| LLM05 | Improper Output Handling | LLM10 | Improper Output Handling | SAST-LLM-002、SAST-INJ-001/002/004 |
| LLM06 | Excessive Agency | LLM03 | Excessive Agency | SAST-LLM-003、SAST-AUTHZ-004 |
| LLM07 | System Prompt Leakage | LLM08 | Hidden Context Exposure（範圍擴及工具 schema、RAG 政策文字等隱藏脈絡） | SAST-LLM-004、SAST-AUTH-001 |
| LLM08 | Vector and Embedding Weaknesses | LLM09 | Vector and Embedding Weaknesses | — |
| LLM09 | Misinformation | LLM07 | Misinformation | — |
| LLM10 | Unbounded Consumption | LLM06 | Unbounded Consumption | SAST-API-004 |
- **ASI26** = OWASP Top 10 for Agentic Applications 2026（2025-12-09 發布）。屬代理式 AI 的風險清單，
  與 LLM Top 10 互補，不取代。本知識庫沒有獨立的 ASI check，人工檢查清單在 `checks/sast-llm.md` 檔尾。

### OWASP Agentic Top 10 對照

| ASI26 | 名稱 | 相關 LLM26 | 本知識庫的 check | 附表十 |
|---|---|---|---|---|
| ASI01 | Agent Goal Hijack | LLM01 | SAST-LLM-001 | —（查檢表外） |
| ASI02 | Tool Misuse & Exploitation | LLM03 | SAST-LLM-003 | 4.1.2 |
| ASI03 | Identity & Privilege Abuse | LLM03 | SAST-LLM-003、SAST-AUTHZ-004、SAST-AUTH-001 | 4.1.2、4.5.5 |
| ASI04 | Agentic Supply Chain Vulnerabilities | LLM04 | SAST-DEP-001（僅元件漏洞通告部分） | 4.5.5 |
| ASI05 | Unexpected Code Execution (RCE) | LLM10 | SAST-LLM-002、SAST-INJ-002 | 4.5.3.1 |
| ASI06 | Memory & Context Poisoning | LLM01、LLM05 | SAST-LLM-001 | —（查檢表外） |
| ASI07 | Insecure Inter-Agent Communication | — | —（人工審查） | —（查檢表外） |
| ASI08 | Cascading Failures | LLM06 | SAST-API-004 | —（查檢表外） |
| ASI09 | Human-Agent Trust Exploitation | LLM07 | —（人工審查） | —（查檢表外） |
| ASI10 | Rogue Agents | LLM03 | SAST-LOG-002 | 4.2 |

- **MTop10**（行動端對照表）= OWASP Mobile Top 10:2024，短碼 M1–M10。
- **MASVS**（行動端對照表）= OWASP MASVS V2.0 控制項編號，僅引用編號。
- **MASWE** = OWASP Mobile Application Security Weakness Enumeration（MASVS 與 MASTG 之間的弱點清單，
  MASWE-0001–0078）。只做類別層級對照，見檔尾「MASWE 類別對照」，不新增欄位、不影響判定。

### 資安署 115 年政府網路攻防演練常見五大風險（參考，不影響判定）

數位發展部資通安全署 2026-12-28 公布 115 年政府網路攻防演練結果：對象為中央及地方政府 72 個機關與關鍵基礎設施提供者，
並把物聯網（IoT）設備列為重點，累計發掘近 400 個潛在弱點。資安署參考 OWASP Top 10 歸納五大常見風險，
要求各機關把這五類納入資通系統開發、維運及委外管理的重點檢視項目，依風險訂改善期限並追蹤成效。
審查政府專案時，可把下表的 check 列為優先檢查。本表不新增 check-id，判定結果不變。
來源：[中央社 2026-12-28](https://www.cna.com.tw/news/afe/202612280287.aspx)、[Newtalk 2026-12-28](https://newtalk.tw/news/view/2026-12-28/1079141)

| 演練歸類 | 占比 | Web25 | 演練所見弱點態樣（摘要） | 優先檢查的 check | 附表十 |
|---|---|---|---|---|---|
| 無效的存取控管 | 23% | A01 | 頁面只顯示一般資訊，回應卻夾帶不應公開的個資；未登入或權限不足仍能查閱資料或操作功能 | SAST-API-002、SAST-API-001、SAST-API-003、SAST-AUTHZ-001、SAST-AUTHZ-002、SAST-AUTHZ-003 | 4.1.2、4.1.3 |
| 驗證機制失效 | 21% | A07 | 出廠預設或易猜密碼、未確實確認登入者身分，可冒用帳號甚至控制網站伺服器；建議依風險導入多因素驗證並對異常登入告警 | SAST-AUTH-001、SAST-AUTH-004（預設密碼另見 `checks/sast-llm.md`「預設與易猜密碼」） | 4.4.2、4.5.5 |
| 不安全的組態設定 | 20% | A02 | 僅供管理人員使用的功能開放到網際網路、管理資訊或系統內部資訊對外暴露、未關閉不必要服務 | DAST-LEAK-001、DAST-LEAK-002、DAST-LEAK-003、DAST-LEAK-004、SAST-AUTHZ-004 | 4.1.3、4.5.5 |
| 注入攻擊 | 17% | A05 | 搜尋欄等輸入功能未妥善處理，外部輸入被當成指令執行 | SAST-INJ-001、SAST-INJ-002、SAST-INJ-004 | 4.5.3.1 |
| 軟體供應鏈失效 | 13% | A03 | 外部軟體或套件有已知漏洞未及時修補、使用來源不明的軟體；應建立軟體及套件清單並掌握來源、版本與更新 | SAST-DEP-001（處置期限見 `controls-appendix10.md` 4.7.1） | 4.5.5、4.7.1 |

## 附表十的七大類

供填寫「附表十」欄位時對照：

| 類別 | 控制措施 |
|---|---|
| 4.1 存取控制 | 帳號管理（含逾期臨時／緊急帳號、閒置帳號禁用；中級起閒置自動登出） / 最小權限 / 遠端存取 |
| 4.2 事件日誌與可歸責性 | 記錄事件（日誌至少保存六個月） / 日誌紀錄內容 / 日誌儲存容量 / 日誌處理失效之回應 / 時戳及校時（定期與基準時間源同步） / 日誌資訊之保護 |
| 4.3 營運持續計畫 | 資訊系統備份 / 備援 |
| 4.4 識別與鑑別 | 內部使用者識別 / 身分鑑別管理 / 鑑別資訊回饋 / 加密模組鑑別 / 非內部使用者識別 |
| 4.5 系統與服務獲得 | SSDLC 需求·設計·開發·測試·部署維運·委外 / 獲得程序 / 系統文件 |
| 4.6 系統與通訊保護 | 傳輸之機密性與完整性 / 資料儲存之安全 |
| 4.7 系統與資訊完整性 | 漏洞修復 / 資訊系統監控 / 軟體及資訊完整性 |

## 本專案補充的類別

下列類別由本專案依 OWASP 等國際清單補充，附表十查檢表未收錄，
但掃描器會標記：

- **注入延伸**——XML 外部實體、不安全的反序列化、HTTP 標頭注入、Open Redirect
- **API 物件層級授權**（BOLA / BOPLA / BFLA）——附表十的存取控制以頁面層級為主
- **API 資產盤點**——影子 API、殭屍 API
- **LLM / Agent 風險**——提示注入、過度代理權、系統提示洩漏；代理式 AI 的 ASI01–ASI10（人工審查清單見 `checks/sast-llm.md` 檔尾）
- **行動 App / MDM**——不安全本機儲存、弱密碼學、明文傳輸、本機驗證繞過、IPC／Deep Link、敏感日誌、WebView；以及 EMM／MDM 註冊、受管 App、遠端抹除
- **供應鏈**——附表十收錄「元件漏洞通告」（見 `SAST-DEP-001`，屬查檢表 4.5.5，不在本節），本專案另補建置流程與發布管道（尚未涵蓋）

這些項目在本表中「附表十」欄標為「—（查檢表外）」。
產出 `checklist.md` 時不會出現在正式勾稽表上，
但**仍應修**——掃描器會標記，驗收一樣過不了。

---

## 行動端對照表（`MAST-*`）

行動端對映的清單與 Web 端不同，因此另立一張表——
`Web21` / `Web25` / `API23` / `LLM25` 對行動 check 是純噪音，反之亦然。

- `L1` / `L2` / `L3` 為《行動應用 App 基本資安檢測基準》的 App 分類；
  `F` 為高安全性 App 的進階加測項目（逆向工程與竄改防護），由送檢單位自行選擇；
  `參` 表示該條在該基準中屬**參考項目**（非必要檢測項目）。
  分級值直接取自 `controls-mas-v4.md`，不另行判斷
- **`參` 不可用 `L1◎` 代替**——`L1◎` 的意思是「L1 類 App 必須符合」，
  拿它標參考項目等於在勾稽表上謊報必要性
- **`平台` 欄決定驗證器要求的程式碼範例語言**：
  `Android`→ kotlin、`iOS`→ swift、`雙平台`→ 兩者、`設定檔`→ xml/plist/gradle 任一。
  一律要求兩種語言會逼出變形內容：純設定檔議題只能把 manifest 屬性
  當註解塞進 kotlin 區塊湊數，而那正是掃描器要比對的東西
- `MASVS` 欄只填控制項編號，**不抄其敘述文字**——MASVS 為 CC BY-SA 4.0，
  具傳染性，與本專案的 MIT 不相容；編號本身不構成著作重製
- `附表十` 欄多為 `—（查檢表外）`：附表十是伺服器視角的資通系統防護基準，
  行動端多數議題不在其收錄範圍。**行動 App 的驗收依據通常是檢測基準，不是附表十**

| check-id | MAS | L1 | L2 | L3 | F | 參 | 平台 | 附表十 | MASVS | MTop10 | CWE |
|---|---|---|---|---|---|---|---|---|---|---|---|
| MAST-STORAGE-001 | MAS 4.1.2.3.7 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.6.2 | MASVS-STORAGE-1 | M9 | CWE-922 |
| MAST-STORAGE-002 | MAS 4.1.2.3.16 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.2.6 | MASVS-STORAGE-2 | M6 | CWE-532 |
| MAST-STORAGE-003 | MAS 4.1.2.3.14 |   |   | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-STORAGE-2 | M9 | CWE-530 |
| MAST-CRYPTO-001 | MAS 4.1.2.3.6 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.6.1 | MASVS-CRYPTO-2 | M10 | CWE-327 |
| MAST-NETWORK-001 | MAS 4.1.2.4.1 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.6.1 | MASVS-NETWORK-1 | M5 | CWE-319 |
| MAST-NETWORK-002 | MAS 4.1.4.2.2 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-NETWORK-2 | M5 | CWE-295 |
| MAST-AUTH-001 | MAS 4.1.4.1.1 |   | ◎ | ◎ |   |   | 雙平台 | 4.1.3 | MASVS-AUTH-1 | M3 | CWE-287 |
| MAST-AUTH-002 | MAS 4.1.4.1.1 |   | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-AUTH-2 | M3 | CWE-287 |
| MAST-PLATFORM-001 | MAS 4.1.2.3.12 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-1 | M8 | CWE-926 |
| MAST-PLATFORM-002 | MAS 4.2.2.1.2 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-2 | M8 | CWE-749 |
| MAST-PLATFORM-003 | MAS 4.1.2.3.13 |   | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-3 | M6 | — |
| MAST-PLATFORM-004 | MAS 4.1.2.3.9 |   |   | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-3 | M6 | — |
| MAST-RESILIENCE-001 | MAS 4.1.5.5.1 |   |   |   | ◎ |   | 雙平台 | —（查檢表外） | MASVS-RESILIENCE-1 | M7 | CWE-693 |
| MAST-RESILIENCE-002 | MAS 4.1.5.5.9 / MAS 4.1.5.5.8 |   |   |   | ◎ |   | 設定檔 | —（查檢表外） | MASVS-RESILIENCE-4 | M8 | CWE-489 |
| MAST-RESILIENCE-003 | MAS 4.1.5.5.7 / MAS 4.1.5.5.3 |   |   |   | ◎ | ◎ | 雙平台 | —（查檢表外） | MASVS-RESILIENCE-4 | M7 | CWE-693 |
| MAST-RESILIENCE-004 | MAS 4.1.5.2.1 |   |   |   |   | ◎ | 雙平台 | —（查檢表外） | MASVS-RESILIENCE-2 | M7 | CWE-354 |
| MAST-RESILIENCE-005 | MAS 4.1.5.5.6 / MAS 4.1.5.5.5 |   |   |   | ◎ | ◎ | 設定檔 | —（查檢表外） | MASVS-RESILIENCE-3 | M7 | — |
| MAST-STORAGE-004 | MAS 4.1.2.3.8 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-STORAGE-1 | M1 | CWE-798 |
| MAST-STORAGE-005 | MAS 4.1.2.3.4 / MAS 4.1.2.3.5 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-STORAGE-2 | M9 | CWE-524 |
| MAST-STORAGE-006 | MAS 4.1.2.3.10 |   |   |   | ◎ |   | 雙平台 | 4.6.2 | MASVS-STORAGE-1 | M1 | CWE-522 |
| MAST-CRYPTO-002 | MAS 4.1.4.2.1 |   | ◎ | ◎ |   |   | 雙平台 | 4.4.2 | MASVS-CRYPTO-1 | M10 | CWE-338 |
| MAST-CRYPTO-003 | MAS 4.1.2.3.15 |   |   |   |   | ◎ | 雙平台 | —（查檢表外） | MASVS-CRYPTO-1 | M10 | CWE-323 |
| MAST-NETWORK-003 | MAS 4.1.4.2.3 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.6.1 | MASVS-NETWORK-1 | M5 | CWE-295 |
| MAST-NETWORK-004 | MAS 4.1.4.2.4 | ◎ | ◎ | ◎ |   |   | 設定檔 | —（查檢表外） | MASVS-NETWORK-1 | M5 | CWE-923 |
| MAST-AUTH-003 | MAS 4.1.4.1.2 |   | ◎ | ◎ |   |   | 雙平台 | 4.1.3 | MASVS-AUTH-3 | M3 | CWE-602 |
| MAST-AUTH-004 | MAS 4.1.3.2.1 |   |   | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-AUTH-1 | M3 | CWE-306 |
| MAST-PLATFORM-005 | MAS 4.1.2.5.3 | ◎ | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-1 | M8 | CWE-926 |
| MAST-PLATFORM-006 | MAS 4.1.5.1.3 | ◎ | ◎ | ◎ |   |   | Android | —（查檢表外） | MASVS-PLATFORM-3 | M8 | CWE-1021 |
| MAST-PLATFORM-007 | MAS 4.1.2.3.11 |   | ◎ | ◎ |   |   | 雙平台 | —（查檢表外） | MASVS-PLATFORM-3 | M6 | CWE-524 |
| MAST-CODE-001 | MAS 4.1.5.4.1 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.7.3 | MASVS-CODE-4 | M4 | CWE-20 |
| MAST-CODE-002 | MAS 4.1.5.4.2 | ◎ | ◎ | ◎ |   |   | 雙平台 | 4.5.3.1 | MASVS-CODE-4 | M4 | CWE-89 |
| MAST-CODE-003 | MAS 4.1.5.3.1 | ◎ | ◎ | ◎ |   |   | 設定檔 | 4.5.5 | MASVS-CODE-3 | M2 | CWE-1104 |
| MAST-PLATFORM-008 | MAS 4.1.1.1.2 | ◎ | ◎ | ◎ |   |   | 設定檔 | —（查檢表外） | MASVS-PRIVACY-1 | M6 | CWE-250 |
| MAST-AUTH-005 | MAS 4.1.2.2.3 |   |   |   | ◎ |   | 雙平台 | 4.4.2 | MASVS-AUTH-1 | M1 | CWE-521 |
| MAST-RESILIENCE-006 | MAS 4.1.5.5.2 / MAS 4.1.5.5.4 |   |   |   |   | ◎ | 雙平台 | —（查檢表外） | MASVS-RESILIENCE-2 | M7 | CWE-354 |
| MAST-PLATFORM-009 | —（查檢表外） |   |   |   |   | ◎ | 設定檔 | —（查檢表外） | MASVS-PLATFORM-1 | M1 | CWE-1021 |

---

## MDM／EMM／MAM 對照表（規格外的延伸）

⚠ **這一組不在本專案原始規格的範圍內。** 原始規格限定「行動應用程式本身的
用戶端程式碼與設定檔」；MDM 控制項是**機關端的裝置管理政策**，
其佐證來自主控台報表與裝置抽樣稽核，不是掃描器規則命中。

保留它們是因為對實際稽核有用，但**獨立一張表就是它的隔離方式**：
欄位刻意精簡，不假裝掛得上檢測基準或 OWASP 清單。

- `MAS` 欄不存在：檢測基準規範的是行動應用程式，不含機關端裝置管理
- `MTop10` / `MASVS` 欄不存在：同上
- 這 8 則**不計入行動端則數**

| check-id | 附表十 | 普 | 中 | 高 | CWE |
|---|---|---|---|---|---|
| MDM-ENROLL-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-APP-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-WIPE-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-LOCK-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-JAIL-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-PATCH-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-VPN-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |
| MDM-MTD-001 | —（查檢表外） | ◎ | ◎ | ◎ | — |

## MASWE 類別對照（行動端，參考用）

來源：https://mas.owasp.org/MASWE/ （2026-11-20 查閱，78 項，皆為 current）。
MASWE 依 MASVS v2 控制項分類；下表只把 MASWE 編號區段對到本知識庫的 check 檔，
方便把實驗室或 MobSF 報告上的 MASWE 編號換回 `MAST-*`。**逐則對照仍以上方行動端對照表的 `MASVS` 欄為準**，
MASWE 不是檢測基準條號，不可填進勾稽表的條號欄。

| MASVS 類別 | MASWE 區段 | 本知識庫的 check 檔 |
|---|---|---|
| MASVS-STORAGE-1／2 | MASWE-0001–0006 | `checks/mast-storage.md` |
| MASVS-CRYPTO-1／2 | MASWE-0007–0017 | `checks/mast-crypto.md` |
| MASVS-AUTH-1／2／3 | MASWE-0018–0025 | `checks/mast-auth.md` |
| MASVS-NETWORK-1／2 | MASWE-0026–0028 | `checks/mast-network.md` |
| MASVS-PLATFORM-1／2／3 | MASWE-0029–0040 | `checks/mast-platform.md` |
| MASVS-CODE-1／2／3／4 | MASWE-0041–0050 | `checks/mast-code.md` |
| MASVS-RESILIENCE-1／2／3／4 | MASWE-0051–0065 | `checks/mast-resilience.md` |
| MASVS-PRIVACY-1／2／3／4 | MASWE-0066–0078 | 無對應 check；同意、資料使用與刪除類流程見 `evidence-mas-process.md` |

MASTG 尚未替每一項 MASWE 提供測試（官方頁面列出測試數為 0 的項目），
這類項目依 MASWE 的「Modes of Introduction」人工判斷，不要寫成「已由掃描器驗證」。
