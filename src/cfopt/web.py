# -*- coding: utf-8 -*-
"""Web 管理界面 + REST API。

单页设计：所有信息都在首页，没有多余页面。
  GET  /                    管理面板（添加域名 + 状态 + 节点明细）
  GET  /status              JSON 状态（浏览器访问给页面）
  GET  /api/domains         域名列表
  POST /api/domains         新增域名
  DEL  /api/domains/<id>    删除域名
  PATCH /api/domains/<id>   修改配置
  POST /api/domains/<id>/scan  立即扫描
  GET  /api/health          健康检查

公网优选（一键）：
  GET  /saas                公网优选页面
  GET  /api/saas            配置（Token 只给掩码）+ 每步进度
  POST /api/saas/config     保存配置
  POST /api/saas/run        后台执行（可带 from_step 从某步重入）
  POST /api/saas/restore    一键还原

所有写操作都校验 Origin（存在时必须与 Host 一致），公网优选接口
额外要求 Content-Type: application/json，防止跨站表单伪造请求。
"""
import html
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__
from .saas import STEPS, SaasError
from .sources import SAAS_TARGETS

TEMPLATE_DIR = os.path.dirname(os.path.abspath(__file__))


def _fmt_age(ts):
    if not ts:
        return "从未"
    delta = int(time.time() - ts)
    if delta < 60:
        return f"{delta} 秒前"
    if delta < 3600:
        return f"{delta // 60} 分钟前"
    if delta < 86400:
        return f"{delta // 3600} 小时前"
    return f"{delta // 86400} 天前"


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


class Handler(BaseHTTPRequestHandler):
    store = None
    scanner = None
    cfg = None
    saas = None          # SaasManager；为 None 时公网优选功能不可用
    server_version = "cfopt/" + __version__

    def log_message(self, fmt, *args):
        pass

    # ------------------------------------------------------------ 分发
    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                self._page_overview()
            elif path == "/status":
                self._page_status()
            elif path in ("/api/health", "/health"):
                # 两个路径都支持：/api/health 是正式接口，
                # /health 给 docker healthcheck 和监控脚本用
                self._json({"ok": True, "version": __version__})
            elif path == "/api/domains":
                self._json({"domains": [d.snapshot() for d in self.store.list()]})
            elif path.startswith("/api/domains/"):
                self._api_get_domain(path)
            elif path == "/saas":
                self._page_saas()
            elif path == "/api/saas":
                self._api_saas_get()
            else:
                self._error_page(404, "页面不存在")
        except ApiError as e:
            self._json({"error": e.message}, e.status)
        except Exception as e:
            self._json({"error": f"服务端异常: {e}"}, 500)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            self._check_origin()
            if path == "/api/domains":
                self._api_add_domain()
            elif path.startswith("/api/saas/"):
                self._check_json_ct()
                self._api_saas_post(path)
            elif path.endswith("/scan") and path.startswith("/api/domains/"):
                self._api_scan(path)
            else:
                raise ApiError("未知接口", 404)
        except ApiError as e:
            self._json({"error": e.message}, e.status)
        except Exception as e:
            self._json({"error": f"服务端异常: {e}"}, 500)

    def do_PATCH(self):
        path = urlparse(self.path).path
        try:
            self._check_origin()
            if path.startswith("/api/domains/"):
                self._api_patch_domain(path)
            else:
                raise ApiError("未知接口", 404)
        except ApiError as e:
            self._json({"error": e.message}, e.status)
        except Exception as e:
            self._json({"error": f"服务端异常: {e}"}, 500)

    def do_DELETE(self):
        path = urlparse(self.path).path
        try:
            self._check_origin()
            if path.startswith("/api/domains/"):
                self._api_delete_domain(path)
            else:
                raise ApiError("未知接口", 404)
        except ApiError as e:
            self._json({"error": e.message}, e.status)
        except Exception as e:
            self._json({"error": f"服务端异常: {e}"}, 500)

    # ------------------------------------------------------------ 安全校验
    def _check_origin(self):
        """浏览器发起的跨站请求会带 Origin；存在时必须与本服务的 Host 一致。

        不带 Origin 的请求（curl、脚本）放行，保持 REST API 可用。
        """
        origin = self.headers.get("Origin")
        if not origin:
            return
        if origin == "null":
            raise ApiError("拒绝跨站请求", 403)
        o = urlparse(origin).netloc.lower()
        hosts = {(self.headers.get("Host") or "").lower(),
                 (self.headers.get("X-Forwarded-Host") or "").lower()}
        if o not in hosts:
            raise ApiError("拒绝跨站请求（Origin 与 Host 不一致）", 403)

    def _check_json_ct(self):
        ct = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ct != "application/json":
            raise ApiError("Content-Type 必须是 application/json", 415)

    # ------------------------------------------------------------ API
    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError("Content-Length 非法")
        if length <= 0:
            return {}
        if length > 64 * 1024:
            raise ApiError("请求体过大", 413)
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError("JSON 格式错误")

    @staticmethod
    def _domain_id(path):
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 3 and parts[0] == "api" and parts[1] == "domains":
            return parts[2]
        raise ApiError("缺少域名 ID", 404)

    def _api_get_domain(self, path):
        d = self.store.get(self._domain_id(path))
        if not d:
            raise ApiError("域名不存在", 404)
        self._json(d.snapshot())

    def _api_add_domain(self):
        body = self._read_json()
        host = (body.get("host") or "").strip()
        colos = body.get("colos") or ["HKG"]
        if isinstance(colos, str):
            colos = [c.strip().upper() for c in colos.split(",") if c.strip()]
        try:
            top_n = int(body.get("top_n") or 2)
            per_net = int(body.get("per_net") or 2)
            interval = int(body.get("interval") or 21600)
        except (TypeError, ValueError):
            raise ApiError("数字参数格式错误")
        if not 1 <= top_n <= 10:
            raise ApiError("top_n 应在 1-10 之间")
        if not 1 <= per_net <= 10:
            raise ApiError("per_net 应在 1-10 之间")
        if interval < 600:
            raise ApiError("扫描周期不能小于 600 秒（避免被判定为扫描）")

        # 先做格式校验，省掉一次无意义的 DNS 查询
        from .store import _valid_host
        if not host:
            raise ApiError("域名不能为空")
        if not _valid_host(host):
            raise ApiError(f"域名格式不合法：{host}")

        # 确认域名真的接入了 Cloudflare，避免白扫 13 分钟
        from .probe import check_domain_on_cloudflare
        cf_ok, detail = check_domain_on_cloudflare(host)
        if cf_ok is False:
            raise ApiError(
                f"{host} 似乎没有接入 Cloudflare：它解析到 "
                f"{', '.join(detail[:3])}，不属于 Cloudflare 网段。"
                "请确认域名已托管到 Cloudflare，且 DNS 记录开启了小黄云（已代理）。")

        try:
            d = self.store.add(host, colos=colos, top_n=top_n,
                               per_net=per_net, interval=interval)
        except ValueError as e:
            raise ApiError(str(e))

        self.scanner.trigger(d)
        resp = {"ok": True, "domain": d.snapshot()}
        if cf_ok is None:
            # 解析不了不阻止，但告知用户
            resp["warning"] = f"未能确认 Cloudflare 归属：{detail}"
        self._json(resp, 201)

    def _api_delete_domain(self, path):
        did = self._domain_id(path)
        if not self.store.remove(did):
            raise ApiError("域名不存在", 404)
        self._json({"ok": True})

    def _api_patch_domain(self, path):
        did = self._domain_id(path)
        d = self.store.get(did)
        if not d:
            raise ApiError("域名不存在", 404)
        body = self._read_json()
        fields = {}
        if "colos" in body:
            c = body["colos"]
            if isinstance(c, str):
                c = [x.strip().upper() for x in c.split(",") if x.strip()]
            if not c:
                raise ApiError("机房不能为空")
            fields["colos"] = c
        for key, lo, hi in (("top_n", 1, 10), ("per_net", 1, 10),
                            ("interval", 600, 604800)):
            if key in body and body[key] is not None:
                try:
                    v = int(body[key])
                except (TypeError, ValueError):
                    raise ApiError(f"{key} 必须是数字")
                if not lo <= v <= hi:
                    raise ApiError(f"{key} 应在 {lo}-{hi} 之间")
                fields[key] = v
        if "enabled" in body:
            fields["enabled"] = bool(body["enabled"])

        d = self.store.update(did, **fields)
        self._json({"ok": True, "domain": d.snapshot()})

    def _api_scan(self, path):
        did = self._domain_id(path)
        d = self.store.get(did)
        if not d:
            raise ApiError("域名不存在", 404)
        if self.scanner.is_running(d.id):
            self._json({"ok": True, "msg": "扫描已在进行中"})
            return
        self.scanner.trigger(d)
        self._json({"ok": True, "msg": "已触发扫描"})

    # ------------------------------------------------------------ 公网优选 API
    def _need_saas(self):
        if self.saas is None:
            raise ApiError("公网优选功能未启用", 503)
        return self.saas

    def _api_saas_get(self):
        m = self._need_saas()
        data = m.ss.public()
        data["busy"] = m.busy
        data["steps_def"] = [{"name": n, "title": t} for n, t in STEPS]
        self._json(data)

    def _api_saas_post(self, path):
        m = self._need_saas()
        body = self._read_json()
        if path == "/api/saas/config":
            fields = {}
            for k in ("token", "hostname", "local_service", "tunnel_id",
                      "target_mode", "community_target", "origin_label",
                      "cdn_label"):
                if k in body and body[k] is not None:
                    v = body[k]
                    if not isinstance(v, str):
                        raise ApiError(f"{k} 必须是字符串")
                    fields[k] = v.strip()
            for lbl in ("origin_label", "cdn_label"):
                v = fields.get(lbl)
                if v is not None and (not v or not all(
                        ch.isalnum() or ch == "-" for ch in v)):
                    raise ApiError("记录名称只能包含字母、数字和 -")
            if "target_mode" in fields and fields["target_mode"] not in (
                    "community", "local"):
                raise ApiError("优选目标不合法")
            if "community_target" in fields and fields["community_target"]:
                from .store import _valid_host
                if not _valid_host(fields["community_target"].lower()):
                    raise ApiError("社区优选域名格式不合法")
            if "local_service" in fields and fields["local_service"] and \
                    not fields["local_service"].startswith(("http://", "https://")):
                raise ApiError("本地服务地址需以 http:// 或 https:// 开头")
            if "hostname" in fields:
                from .store import _valid_host
                h = fields["hostname"].lower().rstrip(".")
                if not _valid_host(h) or "*" in h:
                    raise ApiError(f"穿透域名格式不合法：{h}")
            if "local_top" in body:
                try:
                    n = int(body["local_top"])
                except (TypeError, ValueError):
                    raise ApiError("local_top 必须是数字")
                if not 1 <= n <= 5:
                    raise ApiError("A 记录数量应在 1-5 之间")
                fields["local_top"] = n
            try:
                m.ss.update_config(**fields)
            except SaasError as e:
                raise ApiError(e.message, 409)
            self._json({"ok": True})
        elif path == "/api/saas/run":
            if m.busy:
                self._json({"ok": True, "msg": "已在执行中"})
                return
            step = body.get("from_step")
            if step is not None and step not in [n for n, _ in STEPS]:
                raise ApiError("步骤名不合法")
            m.start_background("run", from_step=step)
            self._json({"ok": True, "msg": "已开始执行"})
        elif path == "/api/saas/restore":
            if m.busy:
                raise ApiError("有任务正在执行，请稍后再还原", 409)
            m.start_background("restore")
            self._json({"ok": True, "msg": "已开始还原"})
        else:
            raise ApiError("未知接口", 404)

    # ------------------------------------------------------------ 响应
    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html, status=200):
        body = html.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error_page(self, status, msg):
        self._send_html(
            f"<!doctype html><meta charset=utf-8><title>{status}</title>"
            "<style>body{font:14px/1.7 system-ui;max-width:600px;margin:80px auto;"
            "padding:0 20px;color:#333}a{color:#0a58ca}</style>"
            f"<h2>{status}</h2><p>{msg}</p><p><a href='/'>返回首页</a></p>",
            status)

    # ------------------------------------------------------------ 主页面
    def _page_overview(self):
        domains = [d.snapshot() for d in self.store.list()]
        cards = "".join(self._domain_card(d) for d in domains)
        if not cards:
            cards = ('<div class="empty">'
                     '<div class="empty-icon">◎</div>'
                     '<p>还没有添加域名</p>'
                     '<p class="hint">在上方输入一个接入 Cloudflare 的域名，'
                     '比如 <code>ai2.kdns.fr</code></p></div>')

        total = len(domains)
        ok_count = sum(1 for d in domains if d["last_scan_ok"])
        pending = sum(1 for d in domains if not d["last_scan_at"])
        # 有任何一个域名正在扫描（有进度）或还没出结果，就开启自动刷新
        scanning_now = any(
            d.get("progress") or not d["last_scan_at"] for d in domains)

        html = f"""<!doctype html><html lang=zh><head><meta charset=utf-8>
<title>Cloudflare 优选管理</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{{box-sizing:border-box}}
body{{font:14px/1.65 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",
sans-serif;max-width:960px;margin:0 auto;padding:26px 20px 80px;color:#1a1a1a;
background:#f6f7f9}}
h1{{font-size:21px;font-weight:660;margin:0 0 3px;letter-spacing:-.01em}}
.sub{{color:#6b7480;font-size:13px;margin:0 0 22px}}
.top{{display:flex;justify-content:space-between;align-items:flex-start;
gap:16px;flex-wrap:wrap;margin-bottom:22px}}
.summary{{display:flex;gap:8px;flex-wrap:wrap}}
.pill{{font-size:12.5px;padding:5px 12px;border-radius:20px;background:#fff;
border:1px solid #e2e5e9;color:#5a6472}}
.pill b{{color:#111}}
.pill.good{{background:#eaf7ec;border-color:#c9e8cf;color:#1a7f37}}
.pill.warn{{background:#fff6e8;border-color:#f2ddb8;color:#a15c07}}
.addbox{{background:#fff;border:1px solid #e2e5e9;border-radius:11px;
padding:18px 20px;margin-bottom:20px}}
.addbox h3{{font-size:13.5px;margin:0 0 13px;font-weight:620;color:#374151}}
.row{{display:flex;gap:9px;flex-wrap:wrap;align-items:flex-end}}
.field{{display:flex;flex-direction:column;gap:5px}}
.field label{{font-size:11.5px;color:#6b7480}}
input,select{{font:13.5px inherit;padding:8px 11px;border:1px solid #d3d8de;
border-radius:7px;background:#fff;color:#111;outline:none}}
input:focus,select:focus{{border-color:#0a58ca;box-shadow:0 0 0 3px rgba(10,88,202,.1)}}
input#host{{min-width:230px}}
button{{font:13.5px inherit;padding:9px 18px;border:none;border-radius:7px;
background:#0a58ca;color:#fff;cursor:pointer;font-weight:550}}
button:hover{{background:#0950b8}}
button:disabled{{background:#b9c0c8;cursor:not-allowed}}
button.ghost{{background:#eceef1;color:#374151}}
button.ghost:hover{{background:#e0e3e8}}
button.danger{{background:#fbe9e9;color:#b42318}}
button.danger:hover{{background:#f7d9d9}}
button.sm{{padding:5px 11px;font-size:12.5px}}
#msg{{display:none;padding:10px 14px;border-radius:7px;margin-bottom:14px;
font-size:13px}}
#msg.ok{{display:block;background:#e6f4e6;color:#1a7f37}}
#msg.bad{{display:block;background:#fbe9e9;color:#b42318}}
.card{{background:#fff;border:1px solid #e2e5e9;border-radius:11px;
padding:18px 20px;margin-bottom:14px}}
.card.off{{opacity:.62}}
.card.scanning{{border-color:#9dc0f0;box-shadow:0 0 0 3px rgba(10,88,202,.07)}}
.chead{{display:flex;justify-content:space-between;align-items:flex-start;
gap:14px;flex-wrap:wrap}}
.host{{font-size:16px;font-weight:650;letter-spacing:-.01em;
font-family:ui-monospace,"SF Mono",Consolas,monospace;display:flex;
align-items:center;gap:9px;flex-wrap:wrap}}
.badge{{font-size:11.5px;font-weight:600;padding:3px 9px;border-radius:20px;
display:inline-flex;align-items:center;gap:5px}}
.badge.ok{{background:#eaf7ec;color:#1a7f37}}
.badge.warn{{background:#fff6e8;color:#a15c07}}
.badge.bad{{background:#fbe9e9;color:#b42318}}
.badge.run{{background:#e8f0fd;color:#0a58ca}}
.dot{{width:7px;height:7px;border-radius:50%;background:currentColor;
display:inline-block}}
.badge.run .dot{{animation:pulse 1s ease-in-out infinite}}
@keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.25}}}}
.meta{{font-size:12px;color:#7a828e;margin-top:5px;line-height:1.7}}
.acts{{display:flex;gap:6px;flex-wrap:wrap}}

.sect{{margin-top:16px;border-top:1px solid #eef0f3;padding-top:13px}}
.sect-t{{font-size:11.5px;color:#8b929c;letter-spacing:.05em;
text-transform:uppercase;font-weight:600;margin-bottom:9px;
display:flex;align-items:center;gap:8px}}
.sect-t span{{text-transform:none;letter-spacing:0;font-weight:400;
color:#a3aab3}}
.now{{display:flex;gap:8px;flex-wrap:wrap}}
.now .ipwrap{{background:#eef7ef;border:1px solid #cfe8cf;border-radius:8px;
padding:8px 12px;display:flex;flex-direction:column;gap:2px;min-width:150px}}
.now .ipwrap .ip{{font-family:ui-monospace,Consolas,monospace;font-size:13.5px;
font-weight:600;color:#14682c}}
.now .ipwrap .lat{{font-size:11.5px;color:#4a7a55}}
.now .none{{background:#fdf3e7;border:1px solid #f5dfc0;border-radius:8px;
padding:9px 13px;color:#b54708;font-size:13px}}

table.nodes{{width:100%;border-collapse:collapse;font-size:12.5px;
margin-top:2px}}
table.nodes th{{text-align:left;font-weight:600;color:#8b929c;font-size:11px;
letter-spacing:.04em;text-transform:uppercase;padding:5px 8px;
border-bottom:1px solid #eef0f3}}
table.nodes td{{padding:6px 8px;border-bottom:1px solid #f4f5f7;
font-family:ui-monospace,Consolas,monospace;color:#374151}}
table.nodes tr:last-child td{{border-bottom:none}}
table.nodes tr.pick td{{background:#f6fbf7}}
table.nodes tr.pick td:first-child{{border-left:2px solid #3fb950;
padding-left:6px}}
table.nodes .colo{{font-family:inherit;color:#5a6472}}
table.nodes .colo.hit{{color:#1a7f37;font-weight:600}}
.bar{{height:5px;background:#eef0f3;border-radius:3px;overflow:hidden;
min-width:50px}}
.bar i{{display:block;height:100%;background:#8fb8f5;border-radius:3px}}
.tag{{font-size:10.5px;padding:2px 7px;border-radius:20px;background:#eaf7ec;
color:#1a7f37;font-weight:600;font-family:inherit}}
.chips{{display:flex;gap:5px;flex-wrap:wrap;margin-top:8px}}
.chip{{font-size:11.5px;background:#eceef1;color:#4b5563;padding:2px 9px;
border-radius:20px;font-family:ui-monospace,Consolas,monospace}}
.chip.hit{{background:#e6f4e6;color:#1a7f37;font-weight:600}}
.err{{font-size:12.5px;color:#b42318;background:#fbe9e9;padding:9px 12px;
border-radius:7px;margin-top:11px}}
.empty{{background:#fff;border:1px dashed #d3d8de;border-radius:11px;
padding:50px 20px;text-align:center;color:#6b7480}}
.empty-icon{{font-size:30px;color:#c8ccd2;margin-bottom:10px}}
.empty p{{margin:4px 0}}
.hint{{font-size:12.5px;color:#8b929c}}
code{{background:#eceef1;padding:2px 6px;border-radius:4px;font-size:12.5px;
font-family:ui-monospace,Consolas,monospace}}
.spin{{display:inline-block;width:12px;height:12px;border:2px solid #c9d8f0;
border-top-color:#0a58ca;border-radius:50%;animation:sp .7s linear infinite;
vertical-align:-2px}}
@keyframes sp{{to{{transform:rotate(360deg)}}}}
.progwrap{{flex:1;min-width:240px;background:#f4f7fc;border:1px solid #d6e4f7;
border-radius:8px;padding:10px 14px}}
.progtop{{font-size:12.5px;color:#3a5a8c;display:flex;align-items:center;
gap:7px;margin-bottom:8px}}
.progbar{{height:6px;background:#dfe9f7;border-radius:3px;overflow:hidden}}
.progbar i{{display:block;height:100%;background:#0a58ca;border-radius:3px;
transition:width .4s ease}}
@media(max-width:640px){{
  .row{{flex-direction:column;align-items:stretch}}
  input#host{{min-width:0}}
  .chead{{flex-direction:column}}
  .top{{flex-direction:column}}
}}
</style></head><body>

<div class="top">
  <div>
    <h1>Cloudflare 优选管理</h1>
    <p class="sub">添加域名后自动优选并下发最优节点 ·
      <a href="/saas">公网优选（一键）→</a></p>
  </div>
  <div class="summary">
    <span class="pill">域名 <b>{total}</b></span>
    <span class="pill {'good' if ok_count == total and total else ''}">
      已接入 <b>{ok_count}</b></span>
    {f'<span class="pill warn">扫描中 <b>{pending}</b></span>' if pending else ''}
  </div>
</div>

<div class="addbox">
  <h3>添加域名</h3>
  <div id="msg"></div>
  <div class="row">
    <div class="field">
      <label>域名（须已接入 Cloudflare）</label>
      <input id="host" placeholder="ai2.kdns.fr" autocomplete="off" spellcheck="false">
    </div>
    <div class="field">
      <label>目标机房</label>
      <select id="colos">
        <option value="HKG">HKG 香港</option>
        <option value="NRT">NRT 东京</option>
        <option value="SIN">SIN 新加坡</option>
        <option value="HKG,NRT">HKG 优先 / NRT 备用</option>
        <option value="HKG,SIN,NRT">HKG 最优，多机房兜底</option>
        <option value="LAX">LAX 洛杉矶</option>
        <option value="SJC">SJC 圣何塞</option>
      </select>
    </div>
    <div class="field">
      <label>下发节点数</label>
      <select id="topn">
        <option value="2">2 个</option>
        <option value="3">3 个</option>
        <option value="1">1 个</option>
      </select>
    </div>
    <div class="field">
      <label>扫描周期</label>
      <select id="interval">
        <option value="21600">6 小时</option>
        <option value="3600">1 小时</option>
        <option value="43200">12 小时</option>
      </select>
    </div>
    <button id="addbtn" onclick="addDomain()">添加并扫描</button>
  </div>
</div>

<div id="list">{cards}</div>

<script>
function showMsg(text, ok) {{
  var m = document.getElementById("msg");
  m.textContent = text;
  m.className = ok ? "ok" : "bad";
  if (ok) setTimeout(function () {{ m.className = ""; }}, 4000);
}}

function addDomain() {{
  var host = document.getElementById("host").value.trim();
  if (!host) {{ showMsg("请填写域名", false); return; }}
  var btn = document.getElementById("addbtn");
  btn.disabled = true; btn.textContent = "添加中...";
  fetch("/api/domains", {{
    method: "POST",
    headers: {{"Content-Type": "application/json"}},
    body: JSON.stringify({{
      host: host,
      colos: document.getElementById("colos").value.split(","),
      top_n: parseInt(document.getElementById("topn").value, 10),
      interval: parseInt(document.getElementById("interval").value, 10)
    }})
  }}).then(function (r) {{
    return r.json().then(function (j) {{ return {{s: r.status, j: j}}; }});
  }}).then(function (res) {{
    if (res.s >= 400) {{ showMsg(res.j.error || "添加失败", false); }}
    else {{
      var w = res.j.warning ? "（" + res.j.warning + "）" : "";
      showMsg("已添加 " + host + "，正在后台扫描..." + w, true);
      setTimeout(function(){{location.reload();}}, 900);
    }}
  }}).catch(function (e) {{ showMsg("请求失败: " + e, false); }})
    .finally(function () {{ btn.disabled = false; btn.textContent = "添加并扫描"; }});
}}

function rescan(id) {{
  fetch("/api/domains/" + id + "/scan", {{method: "POST"}}).then(function () {{
    location.reload();
  }});
}}

function del(id, host) {{
  if (!confirm("确定删除 " + host + " ？")) return;
  fetch("/api/domains/" + id, {{method: "DELETE"}})
    .then(function (r) {{ return r.json(); }})
    .then(function (j) {{ if (j.ok) location.reload(); else alert(j.error || "删除失败"); }});
}}

function toggle(id, enabled) {{
  fetch("/api/domains/" + id, {{
    method: "PATCH",
    headers: {{"Content-Type": "application/json"}},
    body: JSON.stringify({{enabled: enabled}})
  }}).then(function () {{ location.reload(); }});
}}

document.getElementById("host").addEventListener("keydown", function (e) {{
  if (e.key === "Enter") addDomain();
}});

// 扫描中自动刷新，让用户看到进度条和节点出现。
// 用 fetch 局部刷新而不是整页 reload，避免闪烁和滚动位置丢失。
(function () {{
  var scanning = {"true" if scanning_now else "false"};
  if (!scanning) return;

  function tick() {{
    fetch("/api/domains").then(function (r) {{ return r.json(); }})
      .then(function (j) {{
        var still = false;
        for (var i = 0; i < j.domains.length; i++) {{
          if (j.domains[i].progress) {{ still = true; break; }}
          if (!j.domains[i].last_scan_at) {{ still = true; break; }}
        }}
        // 状态有变化（扫描完成）就整页刷新，拿到最终节点列表
        if (!still) {{ location.reload(); return; }}
        setTimeout(tick, 2000);
      }})
      .catch(function () {{ setTimeout(tick, 5000); }});
  }}
  setTimeout(tick, 2000);
}})();
</script>
</body></html>"""
        self._send_html(html)

    # ------------------------------------------------------------ 域名卡片
    def _domain_card(self, d):
        prog = d.get("progress")
        scanning = bool(prog) or not d["last_scan_at"]
        if prog:
            badge = (f'<span class="badge run"><i class="dot"></i>'
                     f'扫描中 {prog["pct"]}%</span>')
        elif not d["last_scan_at"]:
            badge = '<span class="badge run"><i class="dot"></i>排队中</span>'
        elif d["last_scan_ok"]:
            badge = '<span class="badge ok"><i class="dot"></i>已接入</span>'
        else:
            badge = '<span class="badge bad"><i class="dot"></i>未接入</span>'

        # ---- 当前下发节点
        if d["ips"]:
            nodes_now = []
            lat = {n["ip"]: n for n in d["nodes"]}
            for ip in d["ips"]:
                n = lat.get(ip, {})
                ms = n.get("connect_ms")
                colo = n.get("colo", "")
                sub = f"{colo} · {ms:.0f} ms" if ms else colo or "已下发"
                nodes_now.append(
                    f'<div class="ipwrap"><span class="ip">{ip}</span>'
                    f'<span class="lat">{sub}</span></div>')
            now_html = "".join(nodes_now)
        elif prog:
            # 有进度就显示进度条，而不是干巴巴一句"稍候"
            now_html = (
                f'<div class="progwrap">'
                f'<div class="progtop"><span class="spin"></span>'
                f' 正在扫描 {prog["done"]} / {prog["total"]}'
                f' · 已存活 {prog["alive"]}'
                f' · {prog["elapsed"]}s</div>'
                f'<div class="progbar"><i style="width:{prog["pct"]}%"></i></div>'
                f'</div>')
        elif scanning:
            now_html = ('<div class="none"><span class="spin"></span> '
                        '正在排队，马上开始扫描…</div>')
        else:
            now_html = '<div class="none">没有可用节点，请检查域名或换机房</div>'

        # ---- 候选节点表（按延迟排序）
        nodes = d["nodes"]
        if nodes:
            mx = max(n["connect_ms"] for n in nodes) or 1
            rows = []
            for i, n in enumerate(nodes[:20]):
                picked = n["ip"] in d["ips"]
                pct = max(4, n["connect_ms"] / mx * 100)
                # 注意：不要在 f-string 的表达式里嵌套引号。
                # Python 3.11 及以下会报 "f-string expression part cannot
                # include a backslash"。所以先算好字符串再插值。
                cls = "pick" if picked else ""
                colo_cls = "hit" if n["colo"] in d["colos"] else ""
                tag = '<span class="tag">使用中</span>' if picked else ""
                src = html.escape(n.get("source", "") or "网段扫描")
                rows.append(
                    f'<tr class="{cls}">'
                    f'<td>{n["ip"]}</td>'
                    f'<td class="colo {colo_cls}">{n["colo"]}</td>'
                    f'<td>{n["connect_ms"]:.0f} ms</td>'
                    f'<td><div class="bar"><i style="width:{pct:.0f}%"></i></div></td>'
                    f'<td class="src">{src}</td>'
                    f'<td>{tag}</td>'
                    f'</tr>')
            table = f"""<div class="sect">
  <div class="sect-t">候选节点 <span>按延迟排序，前 {min(len(nodes), 20)} 个
    （共 {len(nodes)} 个命中 {",".join(d["colos"])}）</span></div>
  <table class="nodes">
    <tr><th>IP</th><th>机房</th><th>握手</th><th>对比</th><th>来源</th><th></th></tr>
    {"".join(rows)}
  </table>
</div>"""
        else:
            table = ""

        # ---- 机房分布
        dist = sorted(d["colos_found"].items(), key=lambda kv: -kv[1])[:8]
        chip_parts = []
        for c, n in dist:
            chip_cls = "chip hit" if c in d["colos"] else "chip"
            chip_parts.append(f'<span class="{chip_cls}">{c} {n}</span>')
        chips = "".join(chip_parts)
        dist_html = f'<div class="chips">{chips}</div>' if chips else ""

        err = (f'<div class="err">{html.escape(d["last_error"])}</div>'
               if d["last_error"] else "")
        off = "" if d["enabled"] else " off"
        sc = " scanning" if scanning else ""
        toggle_label = "停用" if d["enabled"] else "启用"
        toggle_val = "false" if d["enabled"] else "true"
        best = f' · 最快 {d["best_ms"]:.0f} ms' if d["best_ms"] else ""
        alive = f' · 存活 {d["total_alive"]}' if d["total_alive"] else ""

        return f"""<div class="card{off}{sc}">
  <div class="chead">
    <div>
      <div class="host">{d["host"]} {badge}</div>
      <div class="meta">机房 {",".join(d["colos"])} · 周期 {d["interval"] // 3600}h
        · 上次 {_fmt_age(d["last_scan_at"])}{best}{alive}</div>
    </div>
    <div class="acts">
      <button class="ghost sm" onclick="rescan('{d["id"]}')">扫描</button>
      <button class="ghost sm" onclick="toggle('{d["id"]}', {toggle_val})">{toggle_label}</button>
      <button class="danger sm" onclick="del('{d["id"]}', '{d["host"]}')">删除</button>
    </div>
  </div>
  <div class="sect">
    <div class="sect-t">当前下发 <span>{len(d["ips"])} 个节点</span></div>
    <div class="now">{now_html}</div>
    {dist_html}
  </div>
  {table}
  {err}
</div>"""

    # ------------------------------------------------------------ 公网优选页面
    def _page_saas(self):
        esc = html.escape
        if self.saas is None:
            self._error_page(503, "公网优选功能未启用")
            return
        data = self.saas.ss.public()
        cfg, st = data["config"], data["state"]
        busy = self.saas.busy or st.get("running")
        steps = st.get("steps") or {}

        badge_map = {
            "ok": ("ok", "完成"), "fail": ("bad", "失败"),
            "wait": ("warn", "等待中"), "need_input": ("warn", "需要选择"),
            "running": ("run", "执行中"),
        }
        need = None
        rows = []
        for i, (name, title) in enumerate(STEPS, 1):
            info = steps.get(name) or {}
            cls, label = badge_map.get(info.get("status"), ("", "未开始"))
            if info.get("need_input"):
                need = info["need_input"]
            msg = info.get("msg") or ""
            msg_html = (f'<div class="smsg">{esc(msg)}</div>' if msg else "")
            retry = (f'<button class="ghost sm" onclick="runFrom(\'{esc(name)}\')">'
                     f'从这步重试</button>'
                     if info.get("status") in ("fail", "wait", "need_input",
                                               "ok") and not busy else "")
            rows.append(
                f'<li class="step"><div class="shead"><span class="sn">{i}</span>'
                f'<b>{esc(title)}</b> <span class="badge {cls}">'
                f'<i class="dot"></i>{esc(label)}</span>'
                f'<span class="sp"></span>{retry}</div>{msg_html}</li>')

        # 需要用户在下拉框里选（隧道 / 本地服务）
        need_html = ""
        if need and need.get("options"):
            field = need.get("field", "")
            field_label = {"tunnel_id": "选择隧道",
                           "local_service": "选择本地服务"}.get(field, field)
            opts = "".join(
                f'<option value="{esc(o["value"])}">{esc(o["label"])}</option>'
                for o in need["options"])
            need_html = f"""<div class="addbox need">
  <h3>{esc(field_label)}</h3>
  <div class="row">
    <select id="needsel" data-field="{esc(field)}">{opts}</select>
    <button onclick="chooseNeed()">确定并继续</button>
  </div>
</div>"""

        targets = SAAS_TARGETS
        cur_t = cfg.get("community_target") or targets[0][0]
        if cur_t not in [t for t, _ in targets]:
            targets = targets + [(cur_t, cur_t)]
        t_opts = "".join(
            f'<option value="{esc(v)}"{" selected" if v == cur_t else ""}>'
            f'{esc(lbl)}</option>' for v, lbl in targets)
        mode = cfg.get("target_mode", "community")
        top = int(cfg.get("local_top") or 3)
        top_opts = "".join(
            f'<option value="{n}"{" selected" if n == top else ""}>{n} 个</option>'
            for n in (3, 4, 5, 2, 1))

        chk = st.get("check") or {}
        if chk.get("colo"):
            check_html = (f'<div class="colo-big">{esc(str(chk["colo"]))}</div>'
                          f'<div class="hint">访客落地机房 · 解析到 '
                          f'{esc(", ".join(chk.get("ips") or []))}</div>')
        else:
            check_html = '<div class="hint">完成配置后在这里显示访客实际落地的机房</div>'

        restore = st.get("restore") or {}
        restore_html = ""
        if restore:
            rcls = "ok" if restore.get("status") == "ok" else "bad"
            restore_html = f'<div class="note {rcls}">{esc(restore.get("msg", ""))}</div>'
        err_html = (f'<div class="note bad">{esc(st["error"])}</div>'
                    if st.get("error") else "")
        zone_html = ""
        if st.get("zone_name"):
            zone_html = (f'<div class="meta">zone <code>{esc(st["zone_name"])}</code>'
                         f' · 计划 {esc(st.get("zone_plan") or "未知")}'
                         f' · 隧道 <code>{esc((st.get("tunnel_id") or "")[:8])}</code>'
                         f' · 本地服务 <code>{esc(st.get("local_service") or "")}</code></div>')

        token_ph = (f"已保存：{cfg['token_masked']}（留空则不修改）"
                    if cfg.get("has_token") else "粘贴 Cloudflare API Token")

        page = f"""<!doctype html><html lang=zh><head><meta charset=utf-8>
<title>公网优选（一键） · cfopt</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{{box-sizing:border-box}}
body{{font:14px/1.65 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",
sans-serif;max-width:960px;margin:0 auto;padding:26px 20px 80px;color:#1a1a1a;
background:#f6f7f9}}
h1{{font-size:21px;font-weight:660;margin:0 0 3px}}
.sub{{color:#6b7480;font-size:13px;margin:0 0 22px}}
a{{color:#0a58ca}}
.addbox{{background:#fff;border:1px solid #e2e5e9;border-radius:11px;
padding:18px 20px;margin-bottom:20px}}
.addbox.need{{border-color:#f2ddb8;background:#fffaf1}}
.addbox h3{{font-size:13.5px;margin:0 0 13px;font-weight:620;color:#374151}}
.row{{display:flex;gap:9px;flex-wrap:wrap;align-items:flex-end}}
.field{{display:flex;flex-direction:column;gap:5px;flex:1;min-width:220px}}
.field label{{font-size:11.5px;color:#6b7480}}
input,select{{font:13.5px inherit;padding:8px 11px;border:1px solid #d3d8de;
border-radius:7px;background:#fff;color:#111;outline:none}}
input:focus,select:focus{{border-color:#0a58ca;box-shadow:0 0 0 3px rgba(10,88,202,.1)}}
button{{font:13.5px inherit;padding:9px 18px;border:none;border-radius:7px;
background:#0a58ca;color:#fff;cursor:pointer;font-weight:550}}
button:disabled{{background:#b9c0c8;cursor:not-allowed}}
button.ghost{{background:#eceef1;color:#374151}}
button.danger{{background:#fbe9e9;color:#b42318}}
button.sm{{padding:5px 11px;font-size:12.5px}}
.acts{{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}}
#msg{{display:none;padding:10px 14px;border-radius:7px;margin-bottom:14px;font-size:13px}}
#msg.ok{{display:block;background:#e6f4e6;color:#1a7f37}}
#msg.bad{{display:block;background:#fbe9e9;color:#b42318}}
.note{{white-space:pre-wrap;padding:10px 14px;border-radius:7px;margin:10px 0;font-size:13px}}
.note.ok{{background:#e6f4e6;color:#1a7f37}}
.note.bad{{background:#fbe9e9;color:#b42318}}
ol.steps{{list-style:none;padding:0;margin:0}}
.step{{background:#fff;border:1px solid #e2e5e9;border-radius:9px;padding:11px 14px;
margin-bottom:8px}}
.shead{{display:flex;align-items:center;gap:9px;flex-wrap:wrap}}
.sn{{width:22px;height:22px;border-radius:50%;background:#eceef1;color:#4b5563;
display:inline-flex;align-items:center;justify-content:center;font-size:12px}}
.sp{{flex:1}}
.smsg{{white-space:pre-wrap;font-size:12.5px;color:#4b5563;margin:6px 0 0 31px}}
.badge{{font-size:11.5px;font-weight:600;padding:3px 9px;border-radius:20px;
display:inline-flex;align-items:center;gap:5px;background:#eceef1;color:#6b7480}}
.badge.ok{{background:#eaf7ec;color:#1a7f37}}
.badge.warn{{background:#fff6e8;color:#a15c07}}
.badge.bad{{background:#fbe9e9;color:#b42318}}
.badge.run{{background:#e8f0fd;color:#0a58ca}}
.dot{{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block}}
.meta{{font-size:12px;color:#7a828e;margin-top:8px}}
.hint{{font-size:12.5px;color:#8b929c}}
code{{background:#eceef1;padding:2px 6px;border-radius:4px;font-size:12.5px;
font-family:ui-monospace,Consolas,monospace}}
.colo-big{{font-size:30px;font-weight:700;color:#1a7f37;font-family:ui-monospace,Consolas,monospace}}
.grid{{display:grid;grid-template-columns:2fr 1fr;gap:16px}}
@media(max-width:720px){{.grid{{grid-template-columns:1fr}}.row{{flex-direction:column;align-items:stretch}}}}
</style></head><body>
<h1>公网优选（一键）</h1>
<p class="sub"><a href="/">← 返回优选管理</a> ·
让任何访客访问穿透域名时都走优选 IP（基于 Cloudflare for SaaS 自定义主机名）</p>

<div class="addbox">
  <h3>配置</h3>
  <div id="msg"></div>
  <div class="row">
    <div class="field"><label>Cloudflare API Token（只保存在本机）</label>
      <input id="token" type="password" autocomplete="off" placeholder="{esc(token_ph)}"></div>
    <div class="field"><label>穿透域名（必须是子域名）</label>
      <input id="hostname" value="{esc(cfg.get('hostname') or '')}"
        placeholder="nas.example.com" spellcheck="false"></div>
  </div>
  <div class="row" style="margin-top:10px">
    <div class="field"><label>本地服务地址（可选，不填自动从隧道查找）</label>
      <input id="local_service" value="{esc(cfg.get('local_service') or '')}"
        placeholder="http://192.168.10.6:5666" spellcheck="false"></div>
    <div class="field"><label>优选目标</label>
      <select id="target_mode" onchange="modeChanged()">
        <option value="community"{" selected" if mode == "community" else ""}>社区优选域名</option>
        <option value="local"{" selected" if mode == "local" else ""}>本机测速结果（A 记录，周期刷新）</option>
      </select></div>
    <div class="field" id="f_comm"><label>社区优选域名</label>
      <select id="community_target">{t_opts}</select></div>
    <div class="field" id="f_top"><label>A 记录数量</label>
      <select id="local_top">{top_opts}</select></div>
  </div>
  <div class="acts">
    <button id="runbtn" onclick="saveAndRun()"{" disabled" if busy else ""}>保存并一键配置</button>
    <button class="ghost" onclick="runFrom(null)"{" disabled" if busy else ""}>继续</button>
    <button class="danger" onclick="restoreAll()"{" disabled" if busy else ""}>一键还原</button>
  </div>
  <p class="hint">Token 需要：区域 → DNS → 编辑；区域 → SSL 和证书 → 编辑；
    账户 → Cloudflare Tunnel → 编辑。所有改动都可「一键还原」，你原有的隧道规则不会被删除。</p>
  {err_html}{restore_html}{zone_html}
</div>

{need_html}

<div class="grid">
  <div><ol class="steps">{"".join(rows)}</ol></div>
  <div class="addbox"><h3>验证结果</h3>{check_html}</div>
</div>

<script>
function showMsg(t, ok) {{
  var m = document.getElementById("msg");
  m.textContent = t; m.className = ok ? "ok" : "bad";
}}
function post(path, body) {{
  return fetch(path, {{method: "POST",
    headers: {{"Content-Type": "application/json"}},
    body: JSON.stringify(body || {{}})}})
    .then(function (r) {{ return r.json().then(function (j) {{
      if (r.status >= 400) throw new Error(j.error || ("HTTP " + r.status));
      return j; }}); }});
}}
function val(id) {{ return document.getElementById(id).value.trim(); }}
function modeChanged() {{
  var local = val("target_mode") === "local";
  document.getElementById("f_comm").style.display = local ? "none" : "";
  document.getElementById("f_top").style.display = local ? "" : "none";
}}
modeChanged();
function saveConfig() {{
  return post("/api/saas/config", {{
    token: val("token"), hostname: val("hostname"),
    local_service: val("local_service"), target_mode: val("target_mode"),
    community_target: val("community_target"),
    local_top: parseInt(val("local_top"), 10)
  }});
}}
function saveAndRun() {{
  if (!val("hostname")) {{ showMsg("请填写穿透域名", false); return; }}
  saveConfig().then(function () {{ return post("/api/saas/run", {{}}); }})
    .then(function () {{ location.reload(); }})
    .catch(function (e) {{ showMsg(e.message, false); }});
}}
function runFrom(step) {{
  post("/api/saas/run", step ? {{from_step: step}} : {{}})
    .then(function () {{ location.reload(); }})
    .catch(function (e) {{ showMsg(e.message, false); }});
}}
function chooseNeed() {{
  var s = document.getElementById("needsel"), body = {{}};
  body[s.getAttribute("data-field")] = s.value;
  post("/api/saas/config", body)
    .then(function () {{ return post("/api/saas/run", {{from_step: "verify"}}); }})
    .then(function () {{ location.reload(); }})
    .catch(function (e) {{ showMsg(e.message, false); }});
}}
function restoreAll() {{
  if (!confirm("确定还原？将恢复穿透域名原来的 DNS 记录，并删除 cfopt 创建的记录、自定义主机名和隧道规则（你原有的规则保留）。")) return;
  post("/api/saas/restore", {{}}).then(function () {{ location.reload(); }})
    .catch(function (e) {{ showMsg(e.message, false); }});
}}
(function () {{
  if (!{"true" if busy else "false"}) return;
  function tick() {{
    fetch("/api/saas").then(function (r) {{ return r.json(); }})
      .then(function (j) {{
        if (!j.busy && !(j.state && j.state.running)) {{ location.reload(); return; }}
        setTimeout(tick, 2000);
      }}).catch(function () {{ setTimeout(tick, 5000); }});
  }}
  setTimeout(tick, 2000);
}})();
</script>
</body></html>"""
        self._send_html(page)

    # ------------------------------------------------------------ 状态页
    def _page_status(self):
        domains = [d.snapshot() for d in self.store.list()]
        payload = {"version": __version__, "mode": self.cfg.mode,
                   "domains": domains}
        if "application/json" in (self.headers.get("Accept") or ""):
            self._json(payload)
            return
        pretty = json.dumps(payload, ensure_ascii=False, indent=2)
        html = f"""<!doctype html><html lang=zh><head><meta charset=utf-8>
<title>状态 · cfopt</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
body{{font:14px/1.7 -apple-system,"Segoe UI","PingFang SC",sans-serif;
max-width:820px;margin:0 auto;padding:28px 20px 80px;color:#1a1a1a;
background:#f6f7f9}}
h1{{font-size:20px;font-weight:650;margin:0 0 6px}}
a{{color:#0a58ca;font-size:13px}}
pre{{background:#1b1f24;color:#d6dde4;padding:16px;border-radius:8px;
overflow-x:auto;font-size:12.5px;line-height:1.6;margin-top:16px}}
</style></head><body>
<h1>运行状态</h1><a href="/">← 返回管理面板</a>
<pre>{pretty}</pre>
</body></html>"""
        self._send_html(html)


def serve(cfg, store, scanner, saas=None):
    Handler.cfg = cfg
    Handler.store = store
    Handler.scanner = scanner
    Handler.saas = saas
    return ThreadingHTTPServer(("0.0.0.0", cfg.http_port), Handler)
