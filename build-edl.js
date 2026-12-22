const axios = require('axios');
const fs = require('fs');
const fsPromises = fs.promises;
const path = require('path');
const ip = require('ip');

// --- 基礎路徑設定 ---
const BASE_DIR = __dirname;
const PUBLIC_DIR = path.join(BASE_DIR, 'public');
const RAW_DIR = path.join(BASE_DIR, 'raw');
const CUSTOM_DIR = path.join(BASE_DIR, 'custom');

const RAW_MERGED_FILE = path.join(PUBLIC_DIR, 'edl_raw.txt');
const OUTPUT_FILE = path.join(PUBLIC_DIR, 'edl.txt');
const CLOUD_ALL_FILE = path.join(PUBLIC_DIR, 'cloud-all.txt');
const CUSTOM_IP_OUTPUT = path.join(PUBLIC_DIR, 'ip.txt');

// --- AbuseIPDB 設定（由環境變數讀取，禁止硬編碼） ---
const ABUSEIPDB_API_KEY = (process.env.ABUSEIPDB_API_KEY || '').trim();
const MAX_AGE_DAYS = 7;
const LIMIT = 10000;
const CIDR_AGGREGATION_THRESHOLD = 3;

function log(msg) {
    const timestamp = new Date().toLocaleString('zh-TW', {
        timeZone: 'Asia/Taipei',
        hour12: false
    }).replace(/\//g, '-');
    console.log(`[${timestamp}] ${msg}`);
}

// ==========================================
// 1. IP / CIDR 工具函式
// ==========================================
function isValidCIDR(str) {
    try {
        if (!str.includes('/')) return false;
        ip.cidrSubnet(str);
        return true;
    } catch {
        return false;
    }
}

function sortIPs(ipList) {
    return ipList.sort((a, b) => {
        try {
            const ipA = a.includes('/') ? a.split('/')[0] : a;
            const ipB = b.includes('/') ? b.split('/')[0] : b;
            return ip.toLong(ipA) - ip.toLong(ipB);
        } catch {
            return a.localeCompare(b);
        }
    });
}

function isPrivateIP(ipAddr) {
    const checkIP = ipAddr.includes('/') ? ipAddr.split('/')[0] : ipAddr;
    try {
        if (!ip.isV4Format(checkIP)) return false;
        if (checkIP.startsWith('10.')) return true;
        if (checkIP.startsWith('192.168.')) return true;
        if (checkIP.startsWith('127.')) return true;
        if (checkIP.startsWith('169.254.')) return true;
        if (checkIP.startsWith('0.')) return true;
        if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(checkIP)) return true;
        const firstOctet = parseInt(checkIP.split('.')[0], 10);
        if (firstOctet >= 224) return true;
        return false;
    } catch {
        return false;
    }
}

function entryToRange(entry) {
    try {
        if (entry.includes('/')) {
            const subnet = ip.cidrSubnet(entry);
            return {
                min: ip.toLong(subnet.networkAddress),
                max: ip.toLong(subnet.broadcastAddress)
            };
        }
        if (ip.isV4Format(entry)) {
            const long = ip.toLong(entry);
            return { min: long, max: long };
        }
        return null;
    } catch {
        return null;
    }
}

function mergeRanges(ranges) {
    const sorted = ranges.slice().sort((a, b) => a.min - b.min);
    const merged = [];
    for (const r of sorted) {
        const last = merged[merged.length - 1];
        if (last && r.min <= last.max + 1) {
            if (r.max > last.max) last.max = r.max;
        } else {
            merged.push({ min: r.min, max: r.max });
        }
    }
    return merged;
}

function buildMergedIndexFromFiles(filePaths) {
    const ranges = [];
    for (const fp of filePaths) {
        readFileLines(fp).forEach(line => {
            const r = entryToRange(line);
            if (r) ranges.push(r);
        });
    }
    return mergeRanges(ranges);
}

function lastCandidate(range, merged) {
    let lo = 0;
    let hi = merged.length - 1;
    let idx = -1;
    while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (merged[mid].min <= range.max) {
            idx = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return idx;
}

function overlapsMerged(range, merged) {
    if (!range || merged.length === 0) return false;
    const idx = lastCandidate(range, merged);
    return idx >= 0 && merged[idx].max >= range.min;
}

function containedInMerged(range, merged) {
    if (!range || merged.length === 0) return false;
    const idx = lastCandidate(range, merged);
    return idx >= 0 && merged[idx].min <= range.min && merged[idx].max >= range.max;
}

function parseIPLines(content) {
    return String(content)
        .split('\n')
        .map(line => {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) return null;
            const cleanLine = trimmed.split(/[#;]/)[0].trim();
            if (ip.isV4Format(cleanLine) || isValidCIDR(cleanLine)) return cleanLine;
            return null;
        })
        .filter(Boolean);
}

function readFileLines(filePath) {
    try {
        if (!fs.existsSync(filePath)) return [];
        const content = fs.readFileSync(filePath, 'utf8');
        return parseIPLines(content);
    } catch (error) {
        log(`[✘] 讀取檔案失敗 ${filePath}: ${error.message}`);
        return [];
    }
}

async function writeAtomicList(targetPath, entries) {
    const dir = path.dirname(targetPath);
    await fsPromises.mkdir(dir, { recursive: true });
    const tmpPath = `${targetPath}.tmp`;
    const body = entries.length > 0 ? entries.join('\n') + '\n' : '';
    await fsPromises.writeFile(tmpPath, body);
    await fsPromises.rename(tmpPath, targetPath);
}

// ==========================================
// 2. 讀取 sources.json 與白名單前處理
// ==========================================
let config = { sources: {}, cloud_sources: {}, exclude_ip_ranges: {} };
let cachedExcludeRanges = [];

function loadConfig() {
    const configPath = path.join(BASE_DIR, 'sources.json');
    if (!fs.existsSync(configPath)) {
        throw new Error('找不到 sources.json');
    }
    config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    log('[✔] 已載入 sources.json 設定檔');

    cachedExcludeRanges = [];
    const excludeData = config.exclude_ip_ranges || {};
    for (const [category, ranges] of Object.entries(excludeData)) {
        if (!Array.isArray(ranges)) continue;
        for (const range of ranges) {
            const r = entryToRange(range);
            if (r) {
                cachedExcludeRanges.push({ ...r, category, range });
            } else {
                log(`[!] exclude_ip_ranges 格式無效 (${category}): ${range}`);
            }
        }
    }
    log(`[ℹ] 已前處理 ${cachedExcludeRanges.length} 筆白名單排除區間`);
}

function isExcludedIP(ipAddr) {
    try {
        const checkIP = ipAddr.includes('/') ? ipAddr.split('/')[0] : ipAddr;
        if (!ip.isV4Format(checkIP)) return { excluded: false };
        const ipLong = ip.toLong(checkIP);
        for (const item of cachedExcludeRanges) {
            if (ipLong >= item.min && ipLong <= item.max) {
                return { excluded: true, category: item.category, range: item.range };
            }
        }
        return { excluded: false };
    } catch {
        return { excluded: false };
    }
}

// ==========================================
// 3. 通用下載函式（含重試）
// ==========================================
async function fetchWithRetry(url, timeoutMs = 20000) {
    const MAX_RETRIES = 3;
    const RETRY_DELAY_MS = 3000;

    for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
        try {
            const res = await axios.get(url, { timeout: timeoutMs });
            if (res.status !== 200) {
                throw new Error(`HTTP 狀態碼異常: ${res.status}`);
            }
            return res.data;
        } catch (err) {
            log(`[!] 下載失敗 (${attempt}/${MAX_RETRIES}) ${url}: ${err.message}`);
            if (attempt < MAX_RETRIES) {
                await new Promise(resolve => setTimeout(resolve, RETRY_DELAY_MS));
            }
        }
    }
    return null;
}

async function fetchRawToFile(url, targetPath) {
    const data = await fetchWithRetry(url, 20000);
    if (!data) return false;
    const text = typeof data === 'string' ? data : JSON.stringify(data);
    await fsPromises.mkdir(path.dirname(targetPath), { recursive: true });
    const tmpPath = `${targetPath}.tmp`;
    await fsPromises.writeFile(tmpPath, text);
    await fsPromises.rename(tmpPath, targetPath);
    log(`[✔] 已下載: ${path.basename(targetPath)}`);
    return true;
}

// ==========================================
// 4. 第 1 層：Cloud Service IP 處理與總表彙整
// ==========================================
async function fetchAndProcessGCP(cfg, outputPath) {
    if (!cfg.url) return false;
    log('[*] 正在抓取 GCP 官方 IP 範圍...');
    const data = await fetchWithRetry(cfg.url, 20000);
    if (!data || !Array.isArray(data.prefixes)) {
        log('[✘] GCP JSON 結構異常，跳過寫入');
        return false;
    }
    const list = [...new Set(
        data.prefixes.filter(item => item?.ipv4Prefix).map(item => item.ipv4Prefix)
    )];
    if (list.length === 0) return false;
    const sorted = sortIPs(list);
    await writeAtomicList(outputPath, sorted);
    log(`[✔] GCP 清單完成: ${sorted.length} 筆 -> ${path.relative(PUBLIC_DIR, outputPath)}`);
    return true;
}

async function fetchAndProcessAzure(cfg, outputPath) {
    const jsonIds = cfg.json_ids || [];
    const csvIds = cfg.csv_ids || [];
    if (jsonIds.length === 0 && csvIds.length === 0) return false;

    log('[*] 正在抓取 Microsoft Azure 官方 IP 範圍...');
    const azureList = [];

    for (const id of jsonIds) {
        const portalHtml = await fetchWithRetry(`https://www.microsoft.com/en-us/download/confirmation.aspx?id=${id}`, 20000);
        if (!portalHtml) continue;
        const match = portalHtml.match(/href="([^"]+download\.microsoft\.com\/download\/[^"]+ServiceTags_[^"]+\.json)"/i);
        if (!match?.[1]) continue;

        const jsonData = await fetchWithRetry(match[1], 30000);
        if (jsonData && Array.isArray(jsonData.values)) {
            jsonData.values.forEach(service => {
                service?.properties?.addressPrefixes?.forEach(prefix => {
                    if (prefix && !prefix.includes(':') && (ip.isV4Format(prefix) || isValidCIDR(prefix))) {
                        azureList.push(prefix);
                    }
                });
            });
            log(`[✔] 已解析 Azure JSON ID: ${id}`);
        }
    }

    for (const id of csvIds) {
        const portalHtml = await fetchWithRetry(`https://www.microsoft.com/en-us/download/confirmation.aspx?id=${id}`, 20000);
        if (!portalHtml) continue;
        const match = portalHtml.match(/href="([^"]+download\.microsoft\.com\/download\/[^"]+msft-public-ips[^"]+\.csv)"/i);
        if (!match?.[1]) continue;

        const csvData = await fetchWithRetry(match[1], 30000);
        if (typeof csvData === 'string') {
            csvData.split('\n').forEach(line => {
                const firstCol = line.trim().split(',')[0].trim();
                if (firstCol && !firstCol.includes(':') && (ip.isV4Format(firstCol) || isValidCIDR(firstCol))) {
                    azureList.push(firstCol);
                }
            });
            log(`[✔] 已解析 Azure CSV ID: ${id}`);
        }
    }

    const unique = [...new Set(azureList)];
    if (unique.length === 0) return false;
    const sorted = sortIPs(unique);
    await writeAtomicList(outputPath, sorted);
    log(`[✔] Azure 清單完成: ${sorted.length} 筆 -> ${path.relative(PUBLIC_DIR, outputPath)}`);
    return true;
}

async function fetchAndProcessAkamai(cfg, outputPath) {
    if (!cfg.url) return false;
    log('[*] 正在抓取 Akamai (Linode) GeoIP 範圍...');
    const csvData = await fetchWithRetry(cfg.url, 20000);
    if (typeof csvData !== 'string') return false;

    const list = [];
    csvData.split('\n').forEach(line => {
        const clean = line.trim();
        if (!clean || clean.startsWith('#')) return;
        const firstCol = clean.split(',')[0].trim();
        if (firstCol && !firstCol.includes(':') && (ip.isV4Format(firstCol) || isValidCIDR(firstCol))) {
            list.push(firstCol);
        }
    });

    const unique = [...new Set(list)];
    if (unique.length === 0) return false;
    const sorted = sortIPs(unique);
    await writeAtomicList(outputPath, sorted);
    log(`[✔] Akamai 清單完成: ${sorted.length} 筆 -> ${path.relative(PUBLIC_DIR, outputPath)}`);
    return true;
}

async function fetchAndProcessGenericCloud(name, cfg, outputPath) {
    if (!cfg.url) {
        log(`[✘] cloud_sources.${name} 缺少 url，跳過`);
        return false;
    }
    const data = await fetchWithRetry(cfg.url, 20000);
    if (!data) return false;

    const entries = [...new Set(parseIPLines(data))].filter(entry => !isPrivateIP(entry));
    if (entries.length === 0) {
        log(`[!] cloud_sources.${name} 解析後無有效 IPv4/CIDR，跳過寫入`);
        return false;
    }
    const sorted = sortIPs(entries);
    await writeAtomicList(outputPath, sorted);
    log(`[✔] ${name} 清單完成: ${sorted.length} 筆 -> ${path.relative(PUBLIC_DIR, outputPath)}`);
    return true;
}

function getCloudOutputPath(name, cfg) {
    const defaultRel = cfg.type === 'gcp'
        ? 'gcp-ipv4.txt'
        : cfg.type === 'azure'
            ? 'azure-ipv4.txt'
            : cfg.type === 'akamai'
                ? 'akamai-ipv4.txt'
                : `ipranges/${name.toLowerCase()}.txt`;
    return path.join(PUBLIC_DIR, cfg.output || defaultRel);
}

async function processCloudSources() {
    const cloudSources = config.cloud_sources || {};
    const generatedFiles = [];

    for (const [name, cfg] of Object.entries(cloudSources)) {
        if (!cfg || cfg.enabled === false) {
            log(`[ℹ] 跳過已停用的雲端來源: ${name}`);
            continue;
        }

        const outputPath = getCloudOutputPath(name, cfg);
        let ok = false;

        switch (cfg.type) {
            case 'gcp':
                ok = await fetchAndProcessGCP(cfg, outputPath);
                break;
            case 'azure':
                ok = await fetchAndProcessAzure(cfg, outputPath);
                break;
            case 'akamai':
                ok = await fetchAndProcessAkamai(cfg, outputPath);
                break;
            case 'generic':
                ok = await fetchAndProcessGenericCloud(name, cfg, outputPath);
                break;
            default:
                log(`[!] cloud_sources.${name} 未知類型 "${cfg.type}"，跳過`);
        }

        if (ok && fs.existsSync(outputPath)) {
            generatedFiles.push(outputPath);
        }
    }

    // 納入 fetch_vps_asn_edl.py 產出的 RIPEstat VPS ASN 清單（public/vps/*.txt）
    const vpsDir = path.join(PUBLIC_DIR, 'vps');
    if (fs.existsSync(vpsDir)) {
        const vpsFiles = fs.readdirSync(vpsDir)
            .filter(f => f.endsWith('.txt') && f !== 'all-vps-ipv4_merged.txt')
            .map(f => path.join(vpsDir, f));
        if (vpsFiles.length > 0) {
            generatedFiles.push(...vpsFiles);
            log(`[ℹ] 已納入 ${vpsFiles.length} 個 RIPEstat VPS ASN 清單至第 1 層索引`);
        }
    }

    // 彙整所有啟用的 Cloud Service IP 為單一總封鎖檔 public/cloud-all.txt
    const allCloudEntries = [];
    for (const fp of generatedFiles) {
        allCloudEntries.push(...readFileLines(fp));
    }
    const uniqueCloudEntries = sortIPs([...new Set(allCloudEntries)].filter(e => !isPrivateIP(e)));

    if (uniqueCloudEntries.length === 0) {
        throw new Error('第 1 層 Cloud Service IP 總數為 0，中止建置以保護防火牆清單');
    }

    await writeAtomicList(CLOUD_ALL_FILE, uniqueCloudEntries);
    log(`[✔] Cloud 總封鎖檔完成: ${uniqueCloudEntries.length} 筆 -> cloud-all.txt`);

    const cloudIndex = buildMergedIndexFromFiles(generatedFiles);
    log(`[ℹ] 第 1 層雲端索引完成: ${generatedFiles.length} 個檔案，合併後 ${cloudIndex.length} 段區間`);
    return cloudIndex;
}

// ==========================================
// 5. 第 2 層：惡意 IP 清單下載、去重與 /24 聚合
// ==========================================
async function updateAbuseIPDB() {
    if (!ABUSEIPDB_API_KEY) {
        log('[ℹ] 未設定環境變數 ABUSEIPDB_API_KEY，跳過 AbuseIPDB 下載');
        return;
    }
    try {
        log('[*] 正在抓取 AbuseIPDB 黑名單...');
        const res = await axios.get('https://api.abuseipdb.com/api/v2/blacklist', {
            headers: { Key: ABUSEIPDB_API_KEY, Accept: 'application/json' },
            params: { maxAgeInDays: MAX_AGE_DAYS, limit: LIMIT },
            timeout: 20000
        });
        if (!res.data || !Array.isArray(res.data.data)) {
            throw new Error('API 回傳格式異常');
        }
        const ipList = res.data.data
            .filter(entry => entry?.ipAddress)
            .map(entry => entry.ipAddress);

        await writeAtomicList(path.join(RAW_DIR, 'abuseipdb.txt'), ipList);
        log(`[✔] AbuseIPDB 下載完成: ${ipList.length} 筆`);
    } catch (err) {
        log(`[✘] AbuseIPDB 抓取失敗: ${err.message}`);
    }
}

function groupToCIDR(ipList, avoidIndex = null, label = '') {
    try {
        const cidrMap = new Map();
        const output = [];
        const cidrList = [];

        ipList.forEach(item => {
            if (item.includes('/')) {
                cidrList.push(item);
            } else if (ip.isV4Format(item)) {
                const base = ip.subnet(item, '255.255.255.0').networkAddress;
                if (!cidrMap.has(base)) cidrMap.set(base, []);
                cidrMap.get(base).push(item);
            }
        });

        cidrMap.forEach((group, base) => {
            if (group.length >= CIDR_AGGREGATION_THRESHOLD) {
                if (avoidIndex && overlapsMerged(entryToRange(`${base}/24`), avoidIndex)) {
                    log(`[ℹ]${label} ${base}/24 與上層清單重疊，不聚合，保留 ${group.length} 筆單一 IP`);
                    output.push(...group);
                } else {
                    output.push(`${base}/24`);
                }
            } else {
                output.push(...group);
            }
        });

        return sortIPs([...output, ...cidrList]);
    } catch (error) {
        log(`[✘] groupToCIDR 錯誤: ${error.message}`);
        return ipList;
    }
}

async function updateExternalSources(cloudIndex) {
    log('[*] 第 2 層：開始下載外部威脅情資來源...');
    await updateAbuseIPDB();

    const sources = config.sources || {};
    for (const [name, url] of Object.entries(sources)) {
        if (name.startsWith('_disabled_') || name.startsWith('#')) {
            log(`[ℹ] 跳過已停用來源: ${name}`);
            continue;
        }
        await fetchRawToFile(url, path.join(RAW_DIR, `${name}.txt`));
    }

    const rawFiles = fs.existsSync(RAW_DIR)
        ? fs.readdirSync(RAW_DIR).filter(f => f.endsWith('.txt'))
        : [];
    const rawIPs = [];
    rawFiles.forEach(file => {
        rawIPs.push(...readFileLines(path.join(RAW_DIR, file)));
    });

    const excludeStats = {};
    let cloudExcluded = 0;

    const filteredIPs = [...new Set(rawIPs)].filter(ipAddr => {
        if (isPrivateIP(ipAddr)) return false;

        const checkResult = isExcludedIP(ipAddr);
        if (checkResult.excluded) {
            excludeStats[checkResult.category] = (excludeStats[checkResult.category] || 0) + 1;
            return false;
        }

        const range = entryToRange(ipAddr);
        if (range && overlapsMerged(range, cloudIndex)) {
            cloudExcluded++;
            return false;
        }
        return true;
    });

    for (const [category, count] of Object.entries(excludeStats)) {
        log(`[🔍] 白名單排除 (${category}): ${count} 筆`);
    }
    log(`[🔍] 第 2 層排除與第 1 層雲端重疊項目: ${cloudExcluded} 筆`);

    // 防空安全煞車：避免全部下載失敗導致空清單部署覆蓋現有防禦
    if (filteredIPs.length === 0) {
        throw new Error('第 2 層洗出的 Raw IP 數量為 0，觸發安全煞車並中止部署');
    }

    const sortedRaw = sortIPs(filteredIPs);
    await writeAtomicList(RAW_MERGED_FILE, sortedRaw);
    log(`[✔] edl_raw.txt 完成: ${sortedRaw.length} 筆`);

    const finalEntries = groupToCIDR(sortedRaw, cloudIndex, '[L2]');
    await writeAtomicList(OUTPUT_FILE, finalEntries);
    log(`[✔] edl.txt 完成 (/24 聚合): ${finalEntries.length} 筆`);
}

// ==========================================
// 6. 選用第 3 層：手動自訂清單 (custom/*.txt -> ip.txt)
// ==========================================
async function processManualCustomList(cloudIndex) {
    if (!fs.existsSync(CUSTOM_DIR)) return;
    const customFiles = fs.readdirSync(CUSTOM_DIR)
        .filter(f => f.endsWith('.txt'))
        .map(f => path.join(CUSTOM_DIR, f));

    if (customFiles.length === 0) return;

    const combined = [];
    customFiles.forEach(fp => combined.push(...readFileLines(fp)));
    if (combined.length === 0) return;

    const edlIndex = fs.existsSync(OUTPUT_FILE) ? buildMergedIndexFromFiles([OUTPUT_FILE]) : [];
    const avoidIndex = mergeRanges([...cloudIndex, ...edlIndex]);

    const unique = [...new Set(combined)].filter(entry => {
        if (isPrivateIP(entry)) return false;
        const range = entryToRange(entry);
        if (!range) return false;
        if (overlapsMerged(range, cloudIndex)) return false;
        if (overlapsMerged(range, edlIndex)) return false;
        return true;
    });

    const finalEntries = groupToCIDR(unique, avoidIndex, '[L3]');
    await writeAtomicList(CUSTOM_IP_OUTPUT, finalEntries);
    log(`[✔] 自訂清單 ip.txt 完成: ${finalEntries.length} 筆`);
}

// ==========================================
// 7. 產生 GitHub Pages 索引頁面 (public/index.html)
// ==========================================
function collectTxtFiles(dir, base = dir) {
    let results = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            results = results.concat(collectTxtFiles(fullPath, base));
        } else if (entry.isFile() && entry.name.endsWith('.txt')) {
            const rel = path.relative(base, fullPath).replace(/\\/g, '/');
            const lineCount = fs.readFileSync(fullPath, 'utf8')
                .split('\n')
                .filter(Boolean).length;
            results.push({ path: rel, count: lineCount });
        }
    }
    return results.sort((a, b) => a.path.localeCompare(b.path));
}

async function generateIndexHtml() {
    const files = collectTxtFiles(PUBLIC_DIR);
    const updatedAt = new Date().toLocaleString('zh-TW', {
        timeZone: 'Asia/Taipei',
        hour12: false
    });

    const rows = files.map(f => `
      <tr>
        <td><a href="./${f.path}">${f.path}</a></td>
        <td>${f.count.toLocaleString()}</td>
      </tr>`).join('');

    const html = `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>EDL 清單總覽</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 40px auto; padding: 0 16px; color: #1f2937; }
    h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
    p.meta { color: #6b7280; font-size: 0.9rem; margin-top: 0; }
    table { width: 100%; border-collapse: collapse; margin-top: 20px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e5e7eb; }
    th { background: #f9fafb; font-weight: 600; }
    a { color: #2563eb; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <h1>External Dynamic Lists (EDL)</h1>
  <p class="meta">最後更新時間（台北時間）：${updatedAt}</p>
  <table>
    <thead>
      <tr>
        <th>檔案路徑</th>
        <th>筆數</th>
      </tr>
    </thead>
    <tbody>${rows}
    </tbody>
  </table>
</body>
</html>
`;
    await fsPromises.writeFile(path.join(PUBLIC_DIR, 'index.html'), html);
    log(`[✔] 已產生 index.html（共列出 ${files.length} 個 EDL 檔案）`);
}

// ==========================================
// 8. 主程式進入點
// ==========================================
async function main() {
    await fsPromises.mkdir(PUBLIC_DIR, { recursive: true });
    await fsPromises.mkdir(RAW_DIR, { recursive: true });

    loadConfig();
    const cloudIndex = await processCloudSources();
    await updateExternalSources(cloudIndex);
    await processManualCustomList(cloudIndex);
    await generateIndexHtml();
    log('[✔] 全部 EDL 建置作業完成！');
}

main().catch(err => {
    log(`[✘] 建置失敗: ${err.message}`);
    process.exit(1);
});
