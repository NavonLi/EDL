# EDL 自動化建置與 GitHub Pages 部署

本專案已移除 Zimbra 相關元件，改由 GitHub Actions 定時抓取雲端業者 IP 與外部威脅情資，並透過 GitHub Pages 發布靜態 `.txt` 清單供 Palo Alto 防火牆（EDL）讀取。

## 目錄結構

- `fetch_vps_asn_edl.py`：RIPEstat BGP 多 ASN 抓取腳本（執行超網合併、白名單挖空與跨廠商去重，輸出至 `public/vps/`）
- `build-edl.js`：核心建置腳本（負責雲端來源下載、整併 `public/vps/`、白名單排除、三層去重、`/24` 聚合與產出總表）
- `sources.json`：所有雲端業者與外部威脅情資來源設定檔
- `.github/workflows/build-edl.yml`：GitHub Actions 自動排程與 GitHub Pages 部署設定
- `custom/`（選用）：若需手動封鎖特定 IP，可在此資料夾放置 `.txt` 檔，建置時會自動過濾並輸出為 `ip.txt`

## 首次上線設定步驟

1. **建立 GitHub Repository**
   - 將此 `github` 資料夾內的所有檔案（含 `.github/` 隱藏資料夾）上傳至 GitHub Repository 的 `main` 分支。
2. **設定 GitHub Pages**
   - 前往 Repository 的 **Settings > Pages**。
   - **Build and deployment > Source** 選擇 **GitHub Actions**。
3. **設定 AbuseIPDB API Key（選用）**
   - 前往 Repository 的 **Settings > Secrets and variables > Actions**。
   - 新增 Repository secret，名稱填寫 `ABUSEIPDB_API_KEY`，值填入您的 API 金鑰。
   - 若未設定此 Secret，腳本會自動略過 AbuseIPDB，其餘來源仍正常運作。
4. **手動觸發第一次建置**
   - 前往 **Actions > Build and Deploy EDL > Run workflow**，執行完成後即可透過 https://navonli.github.io/EDL/ 查看所有清單。

## 如何快速新增 Cloud Service IP 封鎖清單

只需編輯 `sources.json` 中的 `cloud_sources` 區塊即可：

1. **啟用現有預設業者**：將目標（例如 `Cloud_OVH`、`Cloud_Alibaba`、`Cloud_Tencent`）的 `"enabled"` 改為 `true`。
2. **新增其他雲端業者或 ASN**：在 `cloud_sources` 加入一筆 `generic` 設定：
   ```json
   "Cloud_NewProvider": {
     "type": "generic",
     "enabled": true,
     "url": "https://example.com/ip-list.txt",
     "output": "ipranges/newprovider-ipv4.txt"
   }
   ```
3. 推送（Push）至 `main` 分支後，GitHub Actions 會自動執行：
   - 產出該業者的獨立清單（例如 `ipranges/newprovider-ipv4.txt`）。
   - 自動彙整進雲端總封鎖檔 `cloud-all.txt`。
   - 自動讓第 2 層 `edl.txt` 排除這些雲端 IP，避免重複。

## Palo Alto EDL 常用網址

- 清單總覽頁：https://navonli.github.io/EDL/
- 雲端 / VPS IP 總封鎖檔（含 RIPEstat VPS 清單）：https://navonli.github.io/EDL/cloud-all.txt
- RIPEstat VPS 總封鎖檔（僅含多 ASN VPS）：https://navonli.github.io/EDL/vps/all-vps-ipv4_merged.txt
- 個別雲端 / VPS 清單：https://navonli.github.io/EDL/gcp-ipv4.txt、https://navonli.github.io/EDL/ipranges/amazon-ipv4.txt、https://navonli.github.io/EDL/vps/hetzner-ipv4_merged.txt 等
- 惡意情資聚合清單（已排除雲端與 VPS IP）：https://navonli.github.io/EDL/edl.txt
- 惡意情資原始清單（未聚合）：https://navonli.github.io/EDL/edl_raw.txt
