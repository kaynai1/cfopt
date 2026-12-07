# -*- coding: utf-8 -*-
"""社区优选源：把别人已经测好的优选 IP 拉过来当候选。

这些 IP 只是"候选"，不会直接写进 hosts / DNS 应答——
它们会和网段抽样的 IP 一起再走一遍 cfopt 自己的探测（CF-RAY 判机房 + 延迟），
命中目标机房且够快才会被选中。所以某个源挂了、数据过期、或者给的 IP 不在
你要的机房，都不会影响结果，最多是少了一批候选。

两类源：
  - API 源：直接返回 IP 列表（JSON）
  - 分线 CNAME 源：维护者按运营商解析的域名。用带 ECS 的 DoH
    模拟电信 / 联通 / 移动用户去查，拿到各线路当前给出的 IP。
"""
import json
import ssl
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .probe import is_cloudflare_ip

UA = "Mozilla/5.0 cfopt-sources"

# 用来模拟各运营商用户的客户端子网（各地主流 DNS 所在 /24）
CARRIER_SUBNETS = {
    "ct": "202.96.128.0/24",   # 电信
    "cu": "210.21.4.0/24",     # 联通
    "cm": "120.196.165.0/24",  # 移动
}

# 支持 edns_client_subnet 参数的 DoH（JSON 接口），按顺序尝试
DOH_ENDPOINTS = [
    "https://dns.alidns.com/resolve",
    "https://dns.google/resolve",
]

# 分线 / 三网自适应 CNAME 域名
CNAME_SOURCES = {
    "findping": {"ct": "cn-ct-v4.cf.findping.net",
                 "cu": "cn-cu-v4.cf.findping.net",
                 "cm": "cn-cm-v4.cf.findping.net"},
    "777791": {"*": "cf.777791.xyz"},
    "877774": {"ct": "ct.877774.xyz", "cu": "cu.877774.xyz",
               "cm": "cmcc.877774.xyz"},
    "090227": {"*": "cf.090227.xyz"},
    "sinfan": {"*": "saas.sin.fan"},
}

# 「公网优选（一键）」可选的 CNAME 目标：维护者自己做了分线/三网解析的优选域名。
# 中间层 cfopt-cdn 会灰云 CNAME 到这里。第三方停维护就会失效，所以只作可选项。
SAAS_TARGETS = [
    ("cf.090227.xyz", "cf.090227.xyz（三网自适应）"),
    ("cf.877774.xyz", "cf.877774.xyz（三网自适应）"),
    ("cf.777791.xyz", "cf.777791.xyz（三网自适应）"),
    ("saas.sin.fan", "saas.sin.fan（三网自适应）"),
    ("ct.877774.xyz", "ct.877774.xyz（电信）"),
    ("cu.877774.xyz", "cu.877774.xyz（联通）"),
    ("cmcc.877774.xyz", "cmcc.877774.xyz（移动）"),
    ("cn-ct-v4.cf.findping.net", "cn-ct-v4.cf.findping.net（电信）"),
    ("cn-cu-v4.cf.findping.net", "cn-cu-v4.cf.findping.net（联通）"),
    ("cn-cm-v4.cf.findping.net", "cn-cm-v4.cf.findping.net（移动）"),
]

# 直接返回 IP 列表的 API
API_SOURCES = {
    "v2too": "https://ip.v2too.top/api/nodes",
}

ALL_SOURCES = list(API_SOURCES) + list(CNAME_SOURCES)


def parse_sources(raw):
    """SOURCES 环境变量 → 源名称列表。空 / all = 全部；off / none = 关闭。"""
    raw = (raw or "all").strip().lower()
    if raw in ("off", "none", "0", "false", "no"):
        return []
    if raw in ("all", "1", "true", "yes", ""):
        return list(ALL_SOURCES)
    names = [s.strip() for s in raw.split(",") if s.strip()]
    return [n for n in names if n in ALL_SOURCES]


def _get_json(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "application/json"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", "replace"))


def doh_a(name, subnet=None, timeout=5.0):
    """带 ECS 的 DoH 查询，返回 A 记录 IP 列表（自动跟随 CNAME）。失败返回 []。"""
    params = {"name": name, "type": "1"}
    if subnet:
        params["edns_client_subnet"] = subnet
    qs = urllib.parse.urlencode(params)
    for ep in DOH_ENDPOINTS:
        try:
            data = _get_json(f"{ep}?{qs}", timeout)
        except Exception:
            continue
        if data.get("Status") != 0:
            continue
        ips = [a["data"] for a in data.get("Answer", [])
               if a.get("type") == 1 and a.get("data")]
        if ips:
            return ips
    return []


def _fetch_api(name, timeout):
    # v2too 不带参数时可能返回空数组，按运营商分别拉
    base = API_SOURCES[name]
    out = []
    for c in CARRIER_SUBNETS:
        try:
            data = _get_json(f"{base}?carrier={c}", timeout)
        except Exception:
            continue
        if isinstance(data, dict):
            data = data.get("data") or data.get("nodes") or []
        for item in data if isinstance(data, list) else []:
            ip = item.get("ip") if isinstance(item, dict) else item
            if not isinstance(ip, str):
                continue
            carrier = (item.get("carrier") if isinstance(item, dict) else "") or c
            out.append((ip.strip(), name, carrier))
    return out


def _fetch_cname(name, timeout):
    out = []
    for carrier, host in CNAME_SOURCES[name].items():
        carriers = list(CARRIER_SUBNETS) if carrier == "*" else [carrier]
        for c in carriers:
            for ip in doh_a(host, CARRIER_SUBNETS[c], timeout):
                out.append((ip, name, c))
    return out


def fetch_candidates(names, timeout=6.0, log=None):
    """并发拉取所选源，返回去重后的 Cloudflare IP 列表和每个 IP 的来源说明。

    返回 (ips, meta)：ips 是有序去重列表；meta[ip] = ["v2too:cm", ...]
    """
    jobs = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for n in names:
            fn = _fetch_api if n in API_SOURCES else _fetch_cname
            jobs.append((n, pool.submit(fn, n, timeout)))
        raw = []
        for n, fut in jobs:
            try:
                got = fut.result()
            except Exception:
                got = []
            if log:
                log(f"优选源 {n}：{len(got)} 条")
            raw.extend(got)

    ips, meta = [], {}
    for ip, src, carrier in raw:
        if not is_cloudflare_ip(ip):
            continue
        tag = f"{src}:{carrier}" if carrier else src
        if ip not in meta:
            ips.append(ip)
            meta[ip] = []
        if tag not in meta[ip]:
            meta[ip].append(tag)
    return ips, meta
