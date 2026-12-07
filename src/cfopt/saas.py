# -*- coding: utf-8 -*-
"""公网优选（一键）：Cloudflare for SaaS 自定义主机名 + 灰云 CNAME 指向优选目标。

原理（访客视角）：
    访客 → DNS 解析 nas.example.com
         → 灰云 CNAME cfopt-cdn.example.com（仍在本 zone 内，第一跳不出 SaaS zone）
         → 灰云 CNAME 社区优选域名 / 或 A 记录 = 本机测出的最优 IP
         → 访客直接连到优选的 Cloudflare 边缘 IP（SNI = nas.example.com）
         → 边缘按「自定义主机名」匹配到本 zone，回源到回退源 cfopt-origin
         → cfopt-origin 是橙云 CNAME 到 <tunnel_id>.cfargotunnel.com
         → 隧道 ingress 按 Host 头把请求送到 NAS 本地服务

为什么第一跳必须留在 zone 内：如果穿透域名直接 CNAME 到外部优选域名，
CF 会把它判定为「已迁出」的记录（moved），访问直接 403。

本模块的每一步都可以单独重入（幂等）：重复执行不会重复建记录、不会重复
插入 ingress 规则；每一步的结果都写进 SaasStore，面板据此显示进度。

安全约定：
  - API Token 只存本地 saas.json，面板只显示掩码，任何日志/错误信息都不包含它
  - 绝不删除用户原有的 ingress 规则和 DNS 记录；改动前先备份，「一键还原」按备份恢复
"""
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://api.cloudflare.com/client/v4"
UA = "cfopt-saas"

# 面板/日志里展示的步骤顺序与中文名
STEPS = [
    ("verify", "校验 Token 并定位 zone / 隧道"),
    ("origin", "创建回退源并设置 fallback origin"),
    ("ingress", "隧道 ingress 插入规则"),
    ("custom_hostname", "创建自定义主机名并自动验证"),
    ("cdn", "创建中间层 cfopt-cdn（灰云）"),
    ("passthrough", "切换穿透域名到中间层"),
    ("check", "验证访问机房"),
]
STEP_NAMES = [s for s, _ in STEPS]

# 所需 Token 权限（中文名与 CF 面板一致）
PERM_DNS = "区域 → DNS → 编辑"
PERM_SSL = "区域 → SSL 和证书 → 编辑"
PERM_TUNNEL = "账户 → Cloudflare Tunnel → 编辑"
ALL_PERMS = [PERM_DNS, PERM_SSL, PERM_TUNNEL]

# CF 返回的「认证/权限不足」错误码
AUTH_ERROR_CODES = {9109, 10000, 10001, 9103, 1000}


# ====================================================================== 错误
class CFError(Exception):
    """Cloudflare API 调用失败。message 是给用户看的中文说明（不含 Token）。"""

    def __init__(self, message, status=0, codes=None, raw=None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.codes = list(codes or [])
        self.raw = raw

    @property
    def is_auth(self):
        return self.status in (401, 403) or bool(
            set(self.codes) & AUTH_ERROR_CODES)


class SaasError(Exception):
    """流程层面的错误（输入不合法、需要用户选择等），message 为中文。"""

    def __init__(self, message, need_input=None):
        super().__init__(message)
        self.message = message
        # need_input: {"field": "tunnel_id", "options": [...]} —— 面板据此出下拉框
        self.need_input = need_input


class StepPending(Exception):
    """步骤已提交但还没完成（如证书签发中），可稍后重试。"""


def perm_error(missing, detail=""):
    lines = "\n".join(f"  · {p}" for p in missing)
    msg = ("API Token 权限不足，缺少以下权限：\n" + lines +
           "\n请在 Cloudflare 面板 → 我的个人资料 → API 令牌 中编辑该 Token，"
           "补上权限后重试。")
    if detail:
        msg += f"\n（CF 返回：{detail}）"
    return SaasError(msg)


# ====================================================================== Client
class CFClient:
    """Cloudflare API 的极简封装（标准库 urllib）。

    测试时可以传入 transport(method, url, headers, body) -> (status, dict)
    替换真实网络请求。
    """

    def __init__(self, token, base=API_BASE, timeout=20.0, transport=None):
        self._token = token or ""
        self.base = base.rstrip("/")
        self.timeout = timeout
        self._transport = transport or self._urllib_transport

    def __repr__(self):
        # 避免对象被打印时泄露 Token
        return "<CFClient token=***>"

    def _urllib_transport(self, method, url, headers, body):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers=headers)
        ctx = ssl.create_default_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout,
                                        context=ctx) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read().decode() or "{}")
            except Exception:
                payload = {}
            return e.code, payload
        except urllib.error.URLError as e:
            raise CFError(f"无法连接 Cloudflare API：{e.reason}")

    def request(self, method, path, params=None, body=None, full=False):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {"Authorization": f"Bearer {self._token}",
                   "Content-Type": "application/json",
                   "User-Agent": UA}
        status, payload = self._transport(method, url, headers, body)
        payload = payload or {}
        if status >= 400 or payload.get("success") is False:
            errs = payload.get("errors") or []
            codes = [e.get("code") for e in errs if isinstance(e, dict)]
            text = "；".join(f"{e.get('code')}: {e.get('message')}"
                            for e in errs if isinstance(e, dict))
            raise CFError(f"{method} {path} 失败（HTTP {status}）"
                          f"{'：' + text if text else ''}",
                          status=status, codes=codes, raw=payload)
        return payload if full else payload.get("result")

    def get_all(self, path, params=None, per_page=100, max_pages=20):
        """分页拉取列表接口。"""
        out = []
        params = dict(params or {})
        for page in range(1, max_pages + 1):
            params.update(page=page, per_page=per_page)
            payload = self.request("GET", path, params=params, full=True)
            items = payload.get("result") or []
            out.extend(items)
            info = payload.get("result_info") or {}
            total_pages = info.get("total_pages") or 1
            if page >= total_pages or not items:
                break
        return out


# ====================================================================== 工具函数
def mask_token(token):
    if not token:
        return ""
    if len(token) <= 8:
        return "*" * len(token)
    return token[:4] + "*" * 8 + token[-4:]


def normalize_host(h):
    return (h or "").strip().lower().rstrip(".")


def candidate_zones(hostname):
    """nas.ai7.kdns.fr → [nas.ai7.kdns.fr, ai7.kdns.fr, kdns.fr]（逐级向上）。"""
    parts = normalize_host(hostname).split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def insert_ingress(ingress, rules):
    """在 catch-all 之前插入规则；同名 hostname 已存在的跳过。

    返回 (新列表, 实际插入的 hostname 列表)。绝不修改/删除原有规则。
    """
    ingress = [dict(r) for r in (ingress or [])]
    existing = {normalize_host(r.get("hostname")) for r in ingress
                if r.get("hostname") and not r.get("path")}
    to_add = [dict(r) for r in rules
              if normalize_host(r["hostname"]) not in existing]
    if not to_add:
        return ingress, []
    # catch-all：最后一条且没有 hostname
    if ingress and not ingress[-1].get("hostname"):
        new = ingress[:-1] + to_add + [ingress[-1]]
    else:
        new = ingress + to_add + [{"service": "http_status:404"}]
    return new, [normalize_host(r["hostname"]) for r in to_add]


def remove_ingress(ingress, hostnames):
    """只删除指定 hostname 的规则（cfopt 自己加的），其余原样保留。"""
    drop = {normalize_host(h) for h in hostnames}
    return [dict(r) for r in (ingress or [])
            if normalize_host(r.get("hostname")) not in drop or r.get("path")]


def _record_brief(r):
    keep = ("type", "name", "content", "proxied", "ttl", "comment",
            "priority", "data")
    return {k: r[k] for k in keep if k in r and r[k] is not None}


# ====================================================================== 主流程
class SaasManager:
    """一键公网优选的编排器。

    client_factory(token) -> CFClient；resolver(host) -> [ip]；
    prober(ip, host) -> {"colo": ...} 或 None；sleep 可注入以便测试。
    """

    def __init__(self, saas_store, domain_store=None, client_factory=None,
                 resolver=None, prober=None, sleep=time.sleep, log=print,
                 poll_interval=10.0, poll_timeout=600.0):
        self.ss = saas_store
        self.domains = domain_store
        self.client_factory = client_factory or (lambda t: CFClient(t))
        self.resolver = resolver or _default_resolver
        self.prober = prober or _default_prober
        self.sleep = sleep
        self.log = log
        self.poll_interval = poll_interval
        self.poll_timeout = poll_timeout
        self._lock = threading.Lock()
        self._thread = None

    # ------------------------------------------------------------ 公共入口
    @property
    def busy(self):
        return bool(self._thread and self._thread.is_alive())

    def start_background(self, action="run", from_step=None):
        """在后台线程执行（Web 面板用），返回 False 表示已有任务在跑。"""
        if self.busy:
            return False
        target = self.run if action == "run" else self.restore
        kw = {"from_step": from_step} if action == "run" else {}
        self._thread = threading.Thread(target=target, kwargs=kw, daemon=True)
        self._thread.start()
        return True

    def run(self, from_step=None):
        """从 from_step（默认第一个未完成的步骤）顺序执行到结束或失败。"""
        with self._lock:
            st = self.ss.state
            cfg = self.ss.config
            try:
                self._validate_config(cfg, st)
            except SaasError as e:
                st["error"] = e.message
                self.ss.save()
                return False
            st.pop("error", None)
            start = 0
            if from_step in STEP_NAMES:
                start = STEP_NAMES.index(from_step)
            st["running"] = True
            self.ss.save()
            try:
                for name in STEP_NAMES[start:]:
                    if not self._run_step(name):
                        return False
                st["completed_at"] = int(time.time())
                return True
            finally:
                st["running"] = False
                self.ss.save()

    def run_step(self, name):
        """单独执行某一步（重入用）。"""
        with self._lock:
            self._validate_config(self.ss.config, self.ss.state)
            return self._run_step(name)

    def _run_step(self, name):
        st = self.ss.state
        fn = getattr(self, f"step_{name}")
        self._set_step(name, "running", "执行中…")
        try:
            msg = fn(self.ss.config, st)
        except StepPending as e:
            self._set_step(name, "wait", str(e))
            return False
        except SaasError as e:
            self._set_step(name, "need_input" if e.need_input else "fail",
                           e.message, need_input=e.need_input)
            return False
        except CFError as e:
            if e.is_auth:
                err = perm_error(self._guess_missing(name), e.message)
                self._set_step(name, "fail", err.message)
            else:
                self._set_step(name, "fail", e.message)
            return False
        except Exception as e:  # 兜底：任何异常都不能让后台线程静默死掉
            self._set_step(name, "fail", f"内部错误：{e}")
            return False
        self._set_step(name, "ok", msg or "完成")
        return True

    @staticmethod
    def _guess_missing(step):
        return {
            "verify": ALL_PERMS,
            "origin": [PERM_DNS, PERM_SSL],
            "ingress": [PERM_TUNNEL],
            "custom_hostname": [PERM_SSL, PERM_DNS],
            "cdn": [PERM_DNS],
            "passthrough": [PERM_DNS],
            "check": [],
        }.get(step, ALL_PERMS) or ALL_PERMS

    def _set_step(self, name, status, msg, need_input=None):
        steps = self.ss.state.setdefault("steps", {})
        steps[name] = {"status": status, "msg": msg, "at": int(time.time())}
        if need_input:
            steps[name]["need_input"] = need_input
        self.ss.save()
        self.log(f"公网优选 [{name}] {status}：{msg.splitlines()[0] if msg else ''}")

    # ------------------------------------------------------------ 校验
    @staticmethod
    def _validate_config(cfg, st):
        if not cfg.get("token"):
            raise SaasError("请先填写 Cloudflare API Token")
        host = normalize_host(cfg.get("hostname"))
        if not host or "." not in host:
            raise SaasError("请填写穿透域名，例如 nas.example.com")
        mode = cfg.get("target_mode", "community")
        if mode not in ("community", "local"):
            raise SaasError("优选目标只能是「社区优选域名」或「本机测速结果」")
        if mode == "community" and not cfg.get("community_target"):
            raise SaasError("请选择一个社区优选域名")

    def client(self):
        return self.client_factory(self.ss.config["token"])

    # 便于各步骤拼名字
    @staticmethod
    def _fqdn(label, zone):
        return f"{label}.{zone}"

    def origin_fqdn(self, cfg, st):
        return self._fqdn(cfg.get("origin_label") or "cfopt-origin",
                          st["zone_name"])

    def cdn_fqdn(self, cfg, st):
        return self._fqdn(cfg.get("cdn_label") or "cfopt-cdn", st["zone_name"])

    # ============================================================ 第 1 步
    def step_verify(self, cfg, st):
        c = self.client()
        host = normalize_host(cfg["hostname"])

        # 1.1 Token 本身是否有效
        # 注意：账户级 Token 不能调 /user/tokens/verify（会报认证错误），
        # 所以这里失败不立即判死，等下一步查 zone 再下结论。
        verify_err = None
        try:
            res = c.request("GET", "/user/tokens/verify") or {}
            if res.get("status") not in (None, "active"):
                raise SaasError(f"API Token 状态为 {res.get('status')}，不可用")
        except CFError as e:
            if not e.is_auth:
                raise
            verify_err = e

        # 1.2 逐级向上找 zone
        zone = None
        for name in candidate_zones(host):
            try:
                items = c.request("GET", "/zones", params={"name": name}) or []
            except CFError as e:
                if e.is_auth:
                    detail = (verify_err or e).message
                    raise SaasError("API Token 无效、已过期，或没有任何区域的读取"
                                    f"权限，请重新生成后填写。（CF 返回：{detail}）")
                raise
            if items:
                zone = items[0]
                break
        if not zone:
            raise SaasError(
                f"在该 Token 可访问的 zone 里找不到 {host} 所属的域名。"
                "请确认域名已托管在这个 Cloudflare 账户，且 Token 的「区域资源」"
                "包含该域名。")
        zone_name = normalize_host(zone["name"])
        if host == zone_name:
            raise SaasError(
                f"{host} 是 zone 根域。Cloudflare 规定根域不能作为自己 zone 的"
                "自定义主机名（会返回 403），请改用子域名，例如 nas."
                f"{zone_name}。")
        st["zone_id"] = zone["id"]
        st["zone_name"] = zone_name
        st["account_id"] = (zone.get("account") or {}).get("id")
        st["zone_plan"] = (zone.get("plan") or {}).get("name", "")

        # 1.3 三项权限逐一探测（只读接口），缺哪个一次性列全
        missing = []
        details = []
        probes = [
            (PERM_DNS, "GET", f"/zones/{st['zone_id']}/dns_records",
             {"per_page": 1}),
            (PERM_SSL, "GET", f"/zones/{st['zone_id']}/custom_hostnames",
             {"per_page": 1}),
            (PERM_TUNNEL, "GET",
             f"/accounts/{st['account_id']}/cfd_tunnel",
             {"is_deleted": "false", "per_page": 1}),
        ]
        saas_hint = ""
        for perm, method, path, params in probes:
            try:
                c.request(method, path, params=params)
            except CFError as e:
                if e.is_auth:
                    missing.append(perm)
                    details.append(e.message)
                elif perm == PERM_SSL:
                    # 非权限错误多半是 zone 没启用 Cloudflare for SaaS
                    saas_hint = e.message
                else:
                    raise
        if missing:
            raise perm_error(missing, "；".join(details))
        if saas_hint:
            raise SaasError(
                "该 zone 似乎还没启用 Cloudflare for SaaS（自定义主机名）。"
                "请在 CF 面板 → 该域名 → SSL/TLS → 自定义主机名 中启用"
                "（Free 计划需先绑定付款方式，前 100 个主机名免费）。"
                f"（CF 返回：{saas_hint}）")

        # 1.4 定位隧道
        tunnels = c.get_all(f"/accounts/{st['account_id']}/cfd_tunnel",
                            params={"is_deleted": "false"})
        tunnels = [t for t in tunnels if not t.get("deleted_at")]
        tid = cfg.get("tunnel_id") or ""
        if not tid:
            # 若穿透域名当前是 CNAME 到某个隧道，直接用它
            for r in self._records(c, st, host):
                if r["type"] == "CNAME" and r["content"].endswith(
                        ".cfargotunnel.com"):
                    tid = r["content"].split(".")[0]
                    break
        if not tid and len(tunnels) == 1:
            tid = tunnels[0]["id"]
        if not tid:
            if not tunnels:
                raise SaasError("该账户下没有 Cloudflare Tunnel，请先在 "
                                "Zero Trust → 网络 → 隧道 中创建并连接 NAS。")
            raise SaasError(
                "账户下有多个隧道，请选择 NAS 所在的那个。",
                need_input={"field": "tunnel_id", "options": [
                    {"value": t["id"], "label": f"{t.get('name')}（{t['id'][:8]}…"
                     f" · {t.get('status', '')}）"} for t in tunnels]})
        if tunnels and tid not in {t["id"] for t in tunnels}:
            raise SaasError(f"找不到隧道 {tid}，请重新选择")
        st["tunnel_id"] = tid

        # 1.5 读 ingress，找本地服务地址
        conf = self._get_tunnel_config(c, st)
        ingress = (conf.get("config") or {}).get("ingress") or []
        if not conf.get("config") and conf.get("_not_remote"):
            raise SaasError("该隧道是本地配置文件管理（config.yml）的，cfopt 无法"
                            "远程修改 ingress。请在 CF 面板把隧道迁移为远程管理。")
        service = (cfg.get("local_service") or "").strip()
        if not service:
            for r in ingress:
                if normalize_host(r.get("hostname")) == host and r.get("service"):
                    service = r["service"]
                    break
        if not service:
            cands = [r for r in ingress if r.get("hostname") and
                     str(r.get("service", "")).startswith(("http://", "https://"))]
            if len(cands) == 1:
                service = cands[0]["service"]
            elif cands:
                raise SaasError(
                    "隧道里有多条规则，无法确定 NAS 的本地服务地址，请选择。",
                    need_input={"field": "local_service", "options": [
                        {"value": r["service"],
                         "label": f"{r['hostname']} → {r['service']}"}
                        for r in cands]})
            else:
                raise SaasError("隧道里没有可用的服务规则，请手动填写本地服务地址，"
                                "例如 http://192.168.10.6:5666")
        st["local_service"] = service
        return (f"zone {zone_name}（{st['zone_plan'] or '未知计划'}）· "
                f"隧道 {tid[:8]}… · 本地服务 {service}")

    # ------------------------------------------------------------ DNS 工具
    def _records(self, c, st, name, rtype=None):
        params = {"name": name}
        if rtype:
            params["type"] = rtype
        return c.get_all(f"/zones/{st['zone_id']}/dns_records", params=params)

    def _owned(self, st):
        return st.setdefault("owned", {"records": [], "ingress": [],
                                       "custom_hostname_id": None,
                                       "fallback_set": False,
                                       "fallback_prev": None})

    def _own_record(self, st, rid):
        own = self._owned(st)
        if rid and rid not in own["records"]:
            own["records"].append(rid)

    def _ensure_single(self, c, st, name, rtype, content, proxied, comment):
        """保证名字上只有一条 cfopt 的记录（CNAME 用）。

        名字被用户的记录占用时报错，绝不覆盖用户的记录。
        """
        own = self._owned(st)
        recs = self._records(c, st, name)
        foreign = [r for r in recs if r["id"] not in own["records"]]
        if foreign:
            raise SaasError(
                f"{name} 已有不是 cfopt 创建的 DNS 记录，为避免覆盖你的配置已停止。"
                "请在面板里换一个名称，或手动删除该记录后重试。")
        body = {"type": rtype, "name": name, "content": content,
                "proxied": proxied, "ttl": 1 if proxied else 60,
                "comment": comment}
        mine = [r for r in recs if r["type"] == rtype]
        for r in recs:
            if r not in mine[:1]:
                c.request("DELETE", f"/zones/{st['zone_id']}/dns_records/{r['id']}")
                own["records"].remove(r["id"])
        if mine:
            r = mine[0]
            if (r.get("content") != content or
                    bool(r.get("proxied")) != proxied):
                c.request("PATCH",
                          f"/zones/{st['zone_id']}/dns_records/{r['id']}",
                          body=body)
            return r["id"]
        r = c.request("POST", f"/zones/{st['zone_id']}/dns_records", body=body)
        self._own_record(st, r["id"])
        self.ss.save()
        return r["id"]

    def _ensure_txt(self, c, st, name, value):
        """写入一条 TXT（同名可多值），已存在相同内容则跳过。"""
        name = normalize_host(name)
        value = value.strip()
        for r in self._records(c, st, name, "TXT"):
            if r.get("content", "").strip('"') == value.strip('"'):
                return False
        r = c.request("POST", f"/zones/{st['zone_id']}/dns_records", body={
            "type": "TXT", "name": name, "content": value, "ttl": 60,
            "comment": "cfopt: 自定义主机名验证"})
        self._own_record(st, r["id"])
        self.ss.save()
        return True

    # ------------------------------------------------------------ 隧道工具
    def _get_tunnel_config(self, c, st):
        path = (f"/accounts/{st['account_id']}/cfd_tunnel/"
                f"{st['tunnel_id']}/configurations")
        try:
            res = c.request("GET", path) or {}
        except CFError as e:
            if e.status == 404:
                return {"config": None, "_not_remote": True}
            raise
        return res

    def _put_tunnel_config(self, c, st, config):
        path = (f"/accounts/{st['account_id']}/cfd_tunnel/"
                f"{st['tunnel_id']}/configurations")
        c.request("PUT", path, body={"config": config})

    def _ensure_ingress(self, c, st, hosts, service):
        conf = self._get_tunnel_config(c, st)
        config = dict(conf.get("config") or {})
        ingress = config.get("ingress") or []
        rules = [{"hostname": h, "service": service} for h in hosts]
        new, added = insert_ingress(ingress, rules)
        if added:
            config["ingress"] = new
            self._put_tunnel_config(c, st, config)
            own = self._owned(st)
            for h in added:
                if h not in own["ingress"]:
                    own["ingress"].append(h)
            self.ss.save()
        return added

    # ============================================================ 第 2 步
    def step_origin(self, cfg, st):
        c = self.client()
        zid = st["zone_id"]
        origin = self.origin_fqdn(cfg, st)
        self._ensure_single(c, st, origin, "CNAME",
                            f"{st['tunnel_id']}.cfargotunnel.com", True,
                            "cfopt: 自定义主机名回退源")
        self._ensure_ingress(c, st, [origin], st["local_service"])

        own = self._owned(st)
        cur = None
        try:
            cur = c.request("GET", f"/zones/{zid}/custom_hostnames/fallback_origin")
        except CFError as e:
            if e.is_auth:
                raise
            cur = None
        cur_origin = normalize_host((cur or {}).get("origin"))
        if cur_origin != origin:
            if cur_origin and not own["fallback_set"]:
                # 用户原来就配了别的回退源：记下来，还原时放回去
                own["fallback_prev"] = cur_origin
            c.request("PUT", f"/zones/{zid}/custom_hostnames/fallback_origin",
                      body={"origin": origin})
            own["fallback_set"] = True
            self.ss.save()

        status = self._poll(
            lambda: (c.request(
                "GET", f"/zones/{zid}/custom_hostnames/fallback_origin")
                or {}).get("status"),
            lambda s: s == "active",
            fail=lambda s: s in ("deployment_timed_out", "deletion_timed_out"))
        if status != "active":
            raise StepPending(f"回退源 {origin} 当前状态 {status or '未知'}，"
                              "通常 1-5 分钟内生效，可稍后点「继续」重试。")
        return f"回退源 {origin} 已生效"

    # ============================================================ 第 3 步
    def step_ingress(self, cfg, st):
        c = self.client()
        host = normalize_host(cfg["hostname"])
        origin = self.origin_fqdn(cfg, st)
        added = self._ensure_ingress(c, st, [host, origin], st["local_service"])
        if added:
            return f"已在 catch-all 前插入：{', '.join(added)}（原有规则全部保留）"
        return "规则已存在，未做改动"

    # ============================================================ 第 4 步
    def step_custom_hostname(self, cfg, st):
        c = self.client()
        zid = st["zone_id"]
        host = normalize_host(cfg["hostname"])
        origin = self.origin_fqdn(cfg, st)
        own = self._owned(st)

        found = c.request("GET", f"/zones/{zid}/custom_hostnames",
                          params={"hostname": host}) or []
        ch = next((x for x in found
                   if normalize_host(x.get("hostname")) == host), None)
        if ch is None:
            body = {"hostname": host,
                    "ssl": {"method": "txt", "type": "dv",
                            "settings": {"min_tls_version": "1.2"}}}
            if cfg.get("use_custom_origin", True):
                body["custom_origin_server"] = origin
            try:
                ch = c.request("POST", f"/zones/{zid}/custom_hostnames",
                               body=body)
            except CFError as e:
                if "custom_origin_server" in body and not e.is_auth:
                    # 某些计划/账户不接受 custom_origin_server：退回只用 fallback origin
                    body.pop("custom_origin_server")
                    ch = c.request("POST", f"/zones/{zid}/custom_hostnames",
                                   body=body)
                    st["custom_origin_note"] = (
                        "CF 拒绝了 custom_origin_server，已改为仅依赖回退源")
                else:
                    raise
            own["custom_hostname_id"] = ch["id"]
            own["custom_hostname_created"] = True
        elif not own.get("custom_hostname_id"):
            own["custom_hostname_id"] = ch["id"]
            own.setdefault("custom_hostname_created", False)
        self.ss.save()

        cid = own["custom_hostname_id"]
        written = []

        def tick():
            cur = c.request("GET", f"/zones/{zid}/custom_hostnames/{cid}") or {}
            for name, value in _txt_records_of(cur):
                if self._ensure_txt(c, st, name, value):
                    written.append(name)
            ssl_st = (cur.get("ssl") or {}).get("status")
            st["custom_hostname_status"] = {"hostname": cur.get("status"),
                                            "ssl": ssl_st}
            return (cur.get("status"), ssl_st)

        res = self._poll(tick, lambda s: s == ("active", "active"))
        if res != ("active", "active"):
            h, s = res or (None, None)
            raise StepPending(
                f"自定义主机名状态：主机名 {h or '未知'}，证书 {s or '未知'}。"
                "TXT 验证记录已自动写入，CF 校验通常需几分钟到数小时，"
                "可稍后点「继续」重试。")
        note = f"；{st['custom_origin_note']}" if st.get("custom_origin_note") else ""
        return f"{host} 主机名与证书均已 active{note}"

    # ============================================================ 第 5 步
    def step_cdn(self, cfg, st):
        c = self.client()
        cdn = self.cdn_fqdn(cfg, st)
        if cfg.get("target_mode", "community") == "community":
            target = normalize_host(cfg["community_target"])
            self._ensure_single(c, st, cdn, "CNAME", target, False,
                                "cfopt: 中间层（灰云）→ 社区优选域名")
            return f"{cdn} → {target}（灰云 CNAME）"
        ips = self.local_ips(cfg)
        if not ips:
            raise StepPending("本机还没有测速结果，请等待首页扫描完成后点「继续」")
        added, removed = self.sync_a_records(c, st, cdn, ips)
        return (f"{cdn} → {', '.join(ips)}（灰云 A 记录，新增 {added}、删除 {removed}）")

    def local_ips(self, cfg):
        """本机测速结果：取穿透域名在首页的扫描结果，最多 local_top 个。"""
        if not self.domains:
            return []
        host = normalize_host(cfg["hostname"])
        d = self.domains.by_host(host)
        if d is None:
            try:
                # 首页没有这个域名就自动加进去，由现有周期任务负责扫描
                d = self.domains.add(host, top_n=int(cfg.get("local_top") or 3))
            except ValueError:
                return []
        n = max(1, min(5, int(cfg.get("local_top") or 3)))
        return d.get_ips()[:n]

    def sync_a_records(self, c, st, name, ips):
        """A 记录只做差异增删：IP 没变就不碰。"""
        own = self._owned(st)
        recs = self._records(c, st, name)
        foreign = [r for r in recs if r["id"] not in own["records"]]
        if foreign:
            raise SaasError(f"{name} 已有不是 cfopt 创建的 DNS 记录，已停止以免覆盖。")
        added = removed = 0
        want = list(dict.fromkeys(ips))
        for r in recs:
            if r["type"] != "A" or r["content"] not in want:
                c.request("DELETE", f"/zones/{st['zone_id']}/dns_records/{r['id']}")
                own["records"].remove(r["id"])
                removed += 1
        have = {r["content"] for r in recs if r["type"] == "A"}
        for ip in want:
            if ip in have:
                continue
            r = c.request("POST", f"/zones/{st['zone_id']}/dns_records", body={
                "type": "A", "name": name, "content": ip, "proxied": False,
                "ttl": 60, "comment": "cfopt: 中间层（灰云）→ 本机测速优选 IP"})
            self._own_record(st, r["id"])
            added += 1
        self.ss.save()
        return added, removed

    def refresh_local(self):
        """周期任务调用：本机测速模式下按最新扫描结果更新 A 记录。"""
        cfg, st = self.ss.config, self.ss.state
        if cfg.get("target_mode") != "local" or self.busy:
            return None
        if (st.get("steps", {}).get("cdn", {}).get("status") != "ok"
                or not st.get("zone_id")):
            return None
        ips = self.local_ips(cfg)
        if not ips:
            return None
        with self._lock:
            try:
                return self.sync_a_records(self.client(), st,
                                           self.cdn_fqdn(cfg, st), ips)
            except (CFError, SaasError) as e:
                self.log(f"公网优选：刷新 A 记录失败：{getattr(e, 'message', e)}")
                return None

    # ============================================================ 第 6 步
    def step_passthrough(self, cfg, st):
        c = self.client()
        zid = st["zone_id"]
        host = normalize_host(cfg["hostname"])
        cdn = self.cdn_fqdn(cfg, st)
        recs = self._records(c, st, host)
        # 已经是目标状态就不动（幂等）
        if (len(recs) == 1 and recs[0]["type"] == "CNAME"
                and normalize_host(recs[0]["content"]) == cdn
                and not recs[0].get("proxied")):
            return f"{host} 已是灰云 CNAME → {cdn}"

        # 先备份原记录（只备份一次：重入时不能把 cfopt 改过的结果当成原记录）
        if "passthrough_backup" not in st:
            st["passthrough_backup"] = [_record_brief(r) for r in recs]
            self.ss.save()

        body = {"type": "CNAME", "name": host, "content": cdn,
                "proxied": False, "ttl": 60,
                "comment": "cfopt: 穿透域名 → 中间层（原记录已备份）"}
        cname = next((r for r in recs if r["type"] == "CNAME"), None)
        for r in recs:
            if r is not cname and r["type"] in ("A", "AAAA", "CNAME"):
                c.request("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
        if cname:
            c.request("PATCH", f"/zones/{zid}/dns_records/{cname['id']}", body=body)
            st["passthrough_record_id"] = cname["id"]
        else:
            r = c.request("POST", f"/zones/{zid}/dns_records", body=body)
            st["passthrough_record_id"] = r["id"]
        self.ss.save()
        n = len(st["passthrough_backup"])
        return f"{host} → {cdn}（灰云 CNAME，已备份原记录 {n} 条）"

    # ============================================================ 第 7 步
    def step_check(self, cfg, st):
        host = normalize_host(cfg["hostname"])
        ips = self.resolver(host) or []
        if not ips:
            st["check"] = {"ips": [], "colo": None, "at": int(time.time())}
            raise StepPending(f"DoH 暂时解析不到 {host}，DNS 可能仍在传播，稍后重试")
        result = None
        for ip in ips[:3]:
            result = self.prober(ip, host)
            if result and result.get("colo") and result["colo"] != "???":
                break
        colo = (result or {}).get("colo")
        st["check"] = {"ips": ips[:5], "colo": colo,
                       "ms": (result or {}).get("connect_ms"),
                       "status": (result or {}).get("status"),
                       "at": int(time.time())}
        self.ss.save()
        if not colo or colo == "???":
            raise StepPending(f"已解析到 {', '.join(ips[:3])}，但未读到 CF-RAY，"
                              "可能证书还在下发，稍后重试")
        return f"解析到 {', '.join(ips[:3])}，访问落地机房 {colo}"

    # ============================================================ 一键还原
    def restore(self):
        """按备份恢复：还原穿透域名记录，删除 cfopt 创建的一切。"""
        with self._lock:
            cfg, st = self.ss.config, self.ss.state
            if not st.get("zone_id"):
                st["restore"] = {"status": "ok", "msg": "没有需要还原的内容",
                                 "at": int(time.time())}
                self.ss.save()
                return True
            st["running"] = True
            self.ss.save()
            c = self.client()
            zid = st["zone_id"]
            own = self._owned(st)
            done, errors = [], []

            def attempt(label, fn):
                try:
                    fn()
                    done.append(label)
                except CFError as e:
                    errors.append(f"{label}：{e.message}")

            host = normalize_host(cfg.get("hostname"))

            # 1) 穿透域名：先恢复原记录，避免访客断流
            if "passthrough_backup" in st:
                def _restore_pt():
                    for r in self._records(c, st, host):
                        if r["type"] in ("A", "AAAA", "CNAME"):
                            c.request("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
                    for b in st["passthrough_backup"]:
                        if b.get("type") in ("A", "AAAA", "CNAME"):
                            c.request("POST", f"/zones/{zid}/dns_records", body=b)
                    st.pop("passthrough_backup", None)
                    st.pop("passthrough_record_id", None)
                attempt("恢复穿透域名原记录", _restore_pt)

            # 2) 自定义主机名（只删 cfopt 自己建的）
            cid = own.get("custom_hostname_id")
            if cid and own.get("custom_hostname_created"):
                def _del_ch():
                    try:
                        c.request("DELETE", f"/zones/{zid}/custom_hostnames/{cid}")
                    except CFError as e:
                        if e.status != 404:
                            raise
                    own["custom_hostname_id"] = None
                    own["custom_hostname_created"] = False
                attempt("删除自定义主机名", _del_ch)
            elif cid:
                own["custom_hostname_id"] = None

            # 3) 回退源：原来有就放回去，没有就删掉
            if own.get("fallback_set"):
                def _fb():
                    path = f"/zones/{zid}/custom_hostnames/fallback_origin"
                    if own.get("fallback_prev"):
                        c.request("PUT", path, body={"origin": own["fallback_prev"]})
                    else:
                        try:
                            c.request("DELETE", path)
                        except CFError as e:
                            if e.status != 404:
                                raise
                    own["fallback_set"] = False
                    own["fallback_prev"] = None
                attempt("还原 fallback origin", _fb)

            # 4) cfopt 建的 DNS 记录（回退源 / 中间层 / TXT）
            for rid in list(own.get("records") or []):
                def _del(rid=rid):
                    try:
                        c.request("DELETE", f"/zones/{zid}/dns_records/{rid}")
                    except CFError as e:
                        if e.status != 404:
                            raise
                    own["records"].remove(rid)
                attempt(f"删除记录 {rid[:8]}", _del)

            # 5) ingress：只删 cfopt 加的
            if own.get("ingress") and st.get("tunnel_id"):
                def _ing():
                    conf = self._get_tunnel_config(c, st)
                    config = dict(conf.get("config") or {})
                    config["ingress"] = remove_ingress(
                        config.get("ingress") or [], own["ingress"])
                    self._put_tunnel_config(c, st, config)
                    own["ingress"] = []
                attempt("移除 ingress 规则", _ing)

            ok = not errors
            if ok:
                # 配置（Token、域名等）保留，只清进度
                for k in ("steps", "check", "custom_hostname_status",
                          "completed_at", "custom_origin_note"):
                    st.pop(k, None)
            st["restore"] = {
                "status": "ok" if ok else "fail",
                "msg": ("已还原：" + "、".join(done)) if ok else
                       ("部分还原失败，可再次点击「一键还原」重试：\n" +
                        "\n".join(errors)),
                "at": int(time.time())}
            st["running"] = False
            self.ss.save()
            self.log(f"公网优选：一键还原{'完成' if ok else '部分失败'}")
            return ok

    # ------------------------------------------------------------ 轮询
    def _poll(self, fn, done, fail=None):
        deadline = time.monotonic() + self.poll_timeout
        last = None
        while True:
            last = fn()
            if done(last):
                return last
            if fail and fail(last):
                return last
            if time.monotonic() >= deadline:
                return last
            self.sleep(self.poll_interval)


def _txt_records_of(ch):
    """从自定义主机名对象里提取需要写入 DNS 的 TXT 记录 [(name, value)]。"""
    out = []
    ov = ch.get("ownership_verification") or {}
    if (ov.get("type") or "txt").lower() == "txt" and ov.get("name") and ov.get("value"):
        out.append((ov["name"], ov["value"]))
    s = ch.get("ssl") or {}
    for v in s.get("validation_records") or []:
        if v.get("txt_name") and v.get("txt_value"):
            out.append((v["txt_name"], v["txt_value"]))
    if s.get("txt_name") and s.get("txt_value"):
        out.append((s["txt_name"], s["txt_value"]))
    seen, uniq = set(), []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def _default_resolver(host):
    from .sources import doh_a
    return doh_a(host)


def _default_prober(ip, host):
    from .probe import probe_once
    return probe_once(ip, host)


# ====================================================================== 存储
class SaasStore:
    """公网优选的配置与进度，单独存 data/saas.json（原子写入）。

    config：用户输入（含 Token）；state：每步结果、cfopt 创建的资源、备份。
    """

    CONFIG_KEYS = ("token", "hostname", "local_service", "tunnel_id",
                   "target_mode", "community_target", "local_top",
                   "origin_label", "cdn_label", "use_custom_origin")

    def __init__(self, path, log=print):
        self.path = path
        self.log = log
        self._lock = threading.RLock()
        self.config = {"target_mode": "community", "local_top": 3,
                       "origin_label": "cfopt-origin",
                       "cdn_label": "cfopt-cdn", "use_custom_origin": True}
        self.state = {}
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8-sig") as f:
                data = json.load(f)
            self.config.update(data.get("config") or {})
            self.state = data.get("state") or {}
            # 进程重启后不可能还在跑
            self.state["running"] = False
        except Exception as e:
            self.log(f"公网优选配置读取失败，将以空配置启动：{e}")

    def save(self):
        with self._lock:
            payload = {"config": self.config, "state": self.state,
                       "updated_at": int(time.time())}
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False, indent=2)
                os.replace(tmp, self.path)
            except OSError:
                with open(self.path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False, indent=2)

    def update_config(self, **fields):
        """更新配置。token 为空表示保持原值；改了域名/zone 相关项要求先还原。"""
        with self._lock:
            new = {}
            for k in self.CONFIG_KEYS:
                if k in fields and fields[k] is not None:
                    new[k] = fields[k]
            if not new.get("token"):
                new.pop("token", None)
            if "hostname" in new:
                new["hostname"] = normalize_host(new["hostname"])
                if (self.state.get("zone_id") and
                        new["hostname"] != self.config.get("hostname") and
                        self._has_changes()):
                    raise SaasError("已经在线上做过配置，修改穿透域名前请先「一键还原」")
            self.config.update(new)
            self.save()

    def _has_changes(self):
        own = self.state.get("owned") or {}
        return bool(own.get("records") or own.get("ingress") or
                    own.get("custom_hostname_id") or own.get("fallback_set") or
                    "passthrough_backup" in self.state)

    def public(self):
        """给面板/API 的视图：Token 只给掩码。"""
        with self._lock:
            cfg = {k: v for k, v in self.config.items() if k != "token"}
            cfg["token_masked"] = mask_token(self.config.get("token"))
            cfg["has_token"] = bool(self.config.get("token"))
            st = json.loads(json.dumps(self.state))
            return {"config": cfg, "state": st,
                    "has_changes": self._has_changes()}
