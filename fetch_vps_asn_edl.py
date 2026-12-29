#!/usr/bin/env python3
"""
自動化抓取多組高風險 VPS / 機房 ASN 的最新宣告 IPv4 前綴清單：
1. 支援單一廠商對應多組 ASN（如 Contabo 同時包含 AS51167 與 AS141995）
2. 執行 CIDR 去重與超網合併 (Supernetting)
3. 支援全域白名單精準挖空 (address_exclude)
4. 支援跨清單自動去重（依設定順序優先保留，避免重複下發至防火牆）
5. 透過原子寫入 (Atomic Write) 輸出至指定目錄（預設為 ./public/vps）
"""

import ipaddress
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# ================= 參數設定 =================
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "public" / "vps"
OUTPUT_DIR = Path(os.environ.get("EDL_OUTPUT_DIR", str(DEFAULT_OUTPUT_DIR)))
RIPE_API_TEMPLATE = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
REQUEST_TIMEOUT = 30
MAX_RETRIES = 4
RETRY_DELAY_SEC = 5

# 定義各 VPS 提供商對應的 ASN 清單、輸出檔名與最小網段數安全防呆閾值
# 注意：清單順序即為去重優先權（排在越前面的廠商，若與後面廠商或 othercloud 重疊，會優先保留在前面的檔案中）
PROVIDERS = [
    {
        "name": "Hetzner",
        "asns": ["AS24940"],
        "output_file": "hetzner-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Contabo",
        "asns": ["AS51167", "AS141995"],  # 歐洲/全球 + 亞太/新加坡
        "output_file": "contabo-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Scaleway",
        "asns": ["AS12876"],
        "output_file": "scaleway-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Hostinger",
        "asns": ["AS47583"],
        "output_file": "hostinger-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Leaseweb",
        "asns": ["AS60781", "AS28753", "AS16265"],
        "output_file": "leaseweb-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "M247",
        "asns": ["AS9009", "AS51332"],
        "output_file": "m247-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "IONOS",
        "asns": ["AS8560"],
        "output_file": "ionos-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Netcup",
        "asns": ["AS197540"],
        "output_file": "netcup-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "DataCamp",
        "asns": ["AS60068"],
        "output_file": "datacamp-ipv4_merged.txt",
        "min_prefixes": 5,
    },
    {
        "name": "Vercel",
        "asns": ["AS397321"],
        "output_file": "vercel-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "GMO",
        "asns": ["AS58791"],
        "output_file": "gmo-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "SYNLINQ",
        "asns": ["AS44486"],
        "output_file": "synlinq-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "NextGenWebs",
        "asns": ["AS41608"],
        "output_file": "nextgenwebs-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "HOSTGNOME",
        "asns": ["AS201579"],
        "output_file": "hostgnome-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "GSL_Networks",
        "asns": ["AS137409"],
        "output_file": "gsl-networks-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Zenixcloud",
        "asns": ["AS402506"],
        "output_file": "zenixcloud-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Scloud",
        "asns": ["AS142002"],
        "output_file": "scloud-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Heart_Internet",
        "asns": ["AS20738"],
        "output_file": "heart-internet-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Clouvider",
        "asns": ["AS62240", "AS24669", "AS34202", "AS35545"],
        "output_file": "clouvider-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Astrix",
        "asns": ["AS212259"],
        "output_file": "astrix-ipv4_merged.txt",
        "min_prefixes": 1,
    },
    {
        "name": "Voxility",
        "asns": ["AS3223", "AS39743"],
        "output_file": "voxility-ipv4_merged.txt",
        "min_prefixes": 1,
    },
]

# 全域白名單例外：若有合法第三方服務（如監控探針、合作夥伴 API）託管於上述機房，填寫於此
GLOBAL_WHITELIST_CIDRS = [
    # "88.99.100.50/32",
]

# 是否自動從 othercloud.txt 中剔除已納入上述清單的重疊網段
DEDUPLICATE_OTHERCLOUD = True
OTHERCLOUD_PATH = OUTPUT_DIR / "othercloud.txt"
# ============================================


def fetch_asn_ipv4(asn: str, timeout: int) -> list[ipaddress.IPv4Network]:
    """向 RIPEstat API 查詢單一 ASN 目前宣告的所有公網 IPv4 前綴（含重試機制）"""
    url = RIPE_API_TEMPLATE.format(asn=asn)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Enterprise-EDL-Generator/2.0",
            "Accept": "application/json",
        },
    )
    payload = None
    last_exc: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"{asn} HTTP 狀態碼異常: {resp.status}")
                payload = json.loads(resp.read().decode("utf-8"))
            break
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, RuntimeError) as exc:
            last_exc = exc
            if attempt < MAX_RETRIES:
                wait_sec = RETRY_DELAY_SEC * attempt
                print(
                    f"[WARN] {asn} 第 {attempt}/{MAX_RETRIES} 次查詢失敗 ({exc})，{wait_sec} 秒後重試...",
                    file=sys.stderr,
                )
                time.sleep(wait_sec)

    if payload is None:
        raise RuntimeError(f"無法從 RIPEstat 取得 {asn} 資料（已重試 {MAX_RETRIES} 次）: {last_exc}") from last_exc

    prefixes_data = payload.get("data", {}).get("prefixes", [])
    ipv4_networks: list[ipaddress.IPv4Network] = []

    for entry in prefixes_data:
        prefix_str = entry.get("prefix", "").strip()
        if not prefix_str or ":" in prefix_str:
            continue
        try:
            net = ipaddress.IPv4Network(prefix_str, strict=False)
            if net.is_global:
                ipv4_networks.append(net)
        except ValueError:
            continue

    return ipv4_networks


def exclude_cidrs(
    networks: list[ipaddress.IPv4Network], exclusions: list[ipaddress.IPv4Network]
) -> list[ipaddress.IPv4Network]:
    """從目標網段清單中精準剔除指定 IP/網段（支援大網段切割挖空）"""
    if not exclusions:
        return networks

    result = networks
    for ex in exclusions:
        next_result: list[ipaddress.IPv4Network] = []
        for net in result:
            if net.overlaps(ex):
                if ex.subnet_of(net):
                    next_result.extend(net.address_exclude(ex))
                # 若 net 完全被 ex 包含則直接捨棄
            else:
                next_result.append(net)
        result = next_result

    return list(ipaddress.collapse_addresses(result))


def atomic_write_lines(output_path: Path, lines: list[str]) -> None:
    """透過同目錄暫存檔 + os.replace 實現原子寫入，確保防火牆讀取不中斷"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) + "\n"

    fd, tmp_path_str = tempfile.mkstemp(
        dir=str(output_path.parent), prefix=f".{output_path.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_path_str)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def clean_othercloud(all_provider_nets: list[ipaddress.IPv4Network]) -> None:
    """自動清理 othercloud.txt 中與本次抓取清單重疊的網段"""
    if not DEDUPLICATE_OTHERCLOUD or not OTHERCLOUD_PATH.exists():
        return

    new_lines: list[str] = []
    removed = 0

    for line in OTHERCLOUD_PATH.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        try:
            net = ipaddress.IPv4Network(stripped, strict=False)
            if any(net.overlaps(p_net) for p_net in all_provider_nets):
                removed += 1
                continue
        except ValueError:
            pass
        new_lines.append(line)

    if removed > 0:
        atomic_write_lines(OTHERCLOUD_PATH, new_lines)
        print(f"[OK] 已自動從 othercloud.txt 移除 {removed} 筆重疊網段。")


def main() -> int:
    whitelist_nets = [
        ipaddress.IPv4Network(w, strict=False) for w in GLOBAL_WHITELIST_CIDRS
    ]
    seen_networks: list[ipaddress.IPv4Network] = []
    has_error = False
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    for provider in PROVIDERS:
        name = provider["name"]
        asns = provider["asns"]
        out_path = OUTPUT_DIR / provider["output_file"]
        min_req = provider["min_prefixes"]

        try:
            raw_nets: list[ipaddress.IPv4Network] = []
            for asn in asns:
                raw_nets.extend(fetch_asn_ipv4(asn, REQUEST_TIMEOUT))
                time.sleep(0.5)

            raw_count = len(raw_nets)
            # 1. 同廠商多組 ASN 合併去重
            collapsed = list(ipaddress.collapse_addresses(raw_nets))

            # 2. 剔除全域白名單例外
            if whitelist_nets:
                collapsed = exclude_cidrs(collapsed, whitelist_nets)

            # 3. 剔除前面已處理廠商宣告的網段（跨清單去重）
            if seen_networks:
                collapsed = exclude_cidrs(collapsed, seen_networks)

            # 4. 安全閾值檢查
            if len(collapsed) < min_req:
                print(
                    f"[ERROR] {name} ({','.join(asns)}) 合併後僅 {len(collapsed)} 筆（低於閾值 {min_req}），放棄更新舊檔。",
                    file=sys.stderr,
                )
                has_error = True
                continue

            # 5. 寫入檔案並記錄已處理網段
            asn_label = ", ".join(asns)
            header_and_body = [
                f"# Provider: {name} ({asn_label})",
                f"# Source: RIPEstat BGP Announced Prefixes",
                f"# Updated: {now_utc}",
                f"# Raw IPv4 Prefixes: {raw_count} -> Collapsed CIDRs: {len(collapsed)}",
            ] + [str(n) for n in collapsed]

            atomic_write_lines(out_path, header_and_body)
            seen_networks.extend(collapsed)
            print(
                f"[OK] {name:<10} ({asn_label}): 原始 {raw_count:>3} 筆 -> 合併 {len(collapsed):>3} 筆 -> {out_path.name}"
            )

        except Exception as err:
            print(f"[ERROR] {name} 處理失敗: {err}", file=sys.stderr)
            has_error = True

    # 額外彙整輸出一份總表 all-vps-ipv4_merged.txt（供防火牆單一訂閱，節省 EDL 額度）
    if seen_networks:
        all_collapsed = list(ipaddress.collapse_addresses(seen_networks))
        all_out_path = OUTPUT_DIR / "all-vps-ipv4_merged.txt"
        provider_names = ", ".join(p["name"] for p in PROVIDERS)
        all_lines = [
            f"# Combined VPS/Cloud ASN EDL ({provider_names})",
            f"# Source: RIPEstat BGP Announced Prefixes",
            f"# Updated: {now_utc}",
            f"# Total Collapsed CIDRs: {len(all_collapsed)}",
        ] + [str(n) for n in all_collapsed]
        atomic_write_lines(all_out_path, all_lines)
        print(f"[OK] 總表已產出: {len(all_collapsed):>4} 筆 -> {all_out_path.name}")

    # 最後統一檢查並清理 othercloud.txt 重疊項目
    if seen_networks:
        clean_othercloud(seen_networks)

    return 1 if has_error else 0


if __name__ == "__main__":
    sys.exit(main())
