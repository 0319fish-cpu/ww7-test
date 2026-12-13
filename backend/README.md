# WW7 成績後端（草稿，尚未部署）

- src/worker.js：Cloudflare Worker API
- schema.sql：D1 資料表（資料庫名稱 ww7-scores，Worker 綁定名稱 DB）
- client/ww7-sync.js：平板端登入、改密碼、成績暫存與連線後補傳
- wrangler.toml：老師建好 D1 後，把 database_id 填進去（不是密碼）

部署方式：老師在 Cloudflare 把 Workers 連到 GitHub（0319fish-cpu），程式推上去就自動部署。
第一次部署後：在 D1 主控台執行 schema.sql，再打開老師後台設定老師帳號密碼（只有還沒有老師帳號時能設定）。

12-13 本機用 wrangler dev 測過：老師設定與登入、建班級座號、學生預設 0000 登入與強制改密碼、
密碼錯 10 次暫停 5 分鐘、成績補傳重送不重複、知識王排名只給座號、老師重設密碼後學生登出、口說複核、匯出 CSV、CORS。
還沒做：學生登入畫面與老師後台畫面（接到練習網頁上）。
