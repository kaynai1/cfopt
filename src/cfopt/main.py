# -*- coding: utf-8 -*-
"""cfopt 守护进程：多域名优选 + Web 管理面板。

启动流程：
  1. 读 data/domains.json，恢复各域名的配置与上次扫描结果
  2. 起 Web 管理界面（用户可以随时添加/删除域名）
  3. 后台为每个域名独立扫描，结果写入 hosts / 供 DNS 应答

设计原则：**任何情况下都不能让域名解析挂掉**。
  - 扫描失败 → 保留上一次结果
  - 从未扫出结果 → DNS 转发上游，站点照常可访问（只是没优化）
"""
import os
import sys
import threading
import time

from . import __version__, web
from .dnssrv import DnsServer
from .saas import SaasManager, SaasStore
from .scanner import Scanner
from .sources import parse_sources
from .store import DomainStore

LOG_PREFIX = "[cfopt]"


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {LOG_PREFIX} {msg}", flush=True)


# ---------------------------------------------------------------- 配置
class Config:
    def __init__(self):
        self.target_host = os.environ.get("TARGET_HOST", "").strip()
        self.colos = [c.strip().upper() for c in
                      os.environ.get("COLOS", "HKG").split(",") if c.strip()]
        self.per_net = int(os.environ.get("PER_NET", "2"))
        self.workers = int(os.environ.get("WORKERS", "200"))
        self.interval = int(os.environ.get("INTERVAL", "21600"))
        self.top_n = int(os.environ.get("TOP_N", "3"))
        self.timeout = float(os.environ.get("TIMEOUT", "3"))
        self.dns_listen = os.environ.get("DNS_LISTEN", "0.0.0.0:53")
        self.upstreams = self._parse_upstreams(
            os.environ.get("UPSTREAMS", "223.5.5.5:53,119.29.29.29:53"))
        self.data_dir = os.environ.get("DATA_DIR", "/data")
        self.http_port = int(os.environ.get("HTTP_PORT", "8080"))
        # 多域名配置与 mosdns 兼容的 hosts 输出
        self.domains_file = os.path.join(self.data_dir, "domains.json")
        self.hosts_file = os.path.join(self.data_dir, "hosts.txt")
        # 公网优选（一键）的配置与进度（含 API Token，文件权限 600）
        self.saas_file = os.path.join(self.data_dir, "saas.json")
        # 跳过启动自动扫描，只用于 CI 冒烟测试，避免给 CF 发无谓请求
        self.skip_scan = os.environ.get("SKIP_SCAN", "").lower() in ("1", "true", "yes")
        # DNS 绑定失败时是否直接退出。默认 True：宁可起不来，
        # 也不要"看起来在跑但完全不生效"。
        self.fail_fast = os.environ.get("FAIL_FAST", "1").lower() not in ("0", "false", "no")
        # 模式：dns = 起 DNS 服务；hosts = 只写 hosts 文件不起 DNS
        # 只给单机用时选 hosts：少一个可能挂掉的组件，整机解析不依赖容器存活
        self.mode = os.environ.get("MODE", "dns").strip().lower()
        # MODE=hosts 时写入的系统 hosts 文件路径（容器内需挂载宿主机文件）
        self.system_hosts = os.environ.get("SYSTEM_HOSTS", "")
        self.hosts_marker = "cfopt-managed"
        # 社区优选源：all（默认）/ off / 逗号分隔的源名称
        self.sources = parse_sources(os.environ.get("SOURCES", "all"))

    @staticmethod
    def _parse_upstreams(raw):
        out = []
        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue
            if ":" in item and item.count(":") == 1:
                host, port = item.rsplit(":", 1)
                out.append((host, int(port)))
            else:
                out.append((item, 53))
        return out or [("223.5.5.5", 53)]

    def validate(self):
        # 多域名模式下 TARGET_HOST 是可选的：不填就用空配置启动，
        # 用户在 Web 面板里添加域名。填了则作为首次迁移的初始域名。
        if self.target_host and self.interval < 600:
            log(f"警告：INTERVAL={self.interval}s 过短，已提升到 600s")
            self.interval = 600


# ---------------------------------------------------------------- 状态

def write_hosts_all(cfg, domains):
    """把所有已扫描成功的域名写进 hosts 文件。

    data/hosts.txt 用 mosdns 格式（域名在前）；系统 /etc/hosts 用
    标准格式（IP 在前），两者都由这里统一产出。
    """
    rows = [(d.host, d.get_ips()) for d in domains if d.get_ips()]
    if not rows:
        return

    # 1) data/hosts.txt —— mosdns 兼容格式
    try:
        os.makedirs(cfg.data_dir, exist_ok=True)
        tmp = cfg.hosts_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"# cfopt {__version__}  "
                    f"{time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            for host, ips in rows:
                f.write(f"{host} {' '.join(ips)}\n")
        os.replace(tmp, cfg.hosts_file)
        log(f"已写入 {cfg.hosts_file}（{len(rows)} 个域名）")
    except Exception as e:
        log(f"hosts 写入失败：{e}")

    # 2) 系统 hosts —— 仅 hosts 模式
    if cfg.mode == "hosts" and cfg.system_hosts:
        write_system_hosts(cfg, rows)


def write_system_hosts(cfg, rows):
    """把多个域名的优选 IP 写进系统 /etc/hosts，只改自己标记的区块。

    rows 是 [(host, [ip, ...]), ...]。
    单机使用时这比起一个 DNS 服务更稳：容器挂了，hosts 里已有的解析
    依然有效，不会导致整机断网。
    """
    path = cfg.system_hosts
    begin = f"# >>> {cfg.hosts_marker} >>>"
    end = f"# <<< {cfg.hosts_marker} <<<"
    try:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            lines = []

        # 剔除上一次写入的区块，避免重复累积
        kept, skipping = [], False
        for line in lines:
            if line.strip() == begin:
                skipping = True
                continue
            if line.strip() == end:
                skipping = False
                continue
            if not skipping:
                kept.append(line)

        block = [begin]
        count = 0
        for host, ips in rows:
            for ip in ips:
                block.append(f"{ip}\t{host}")
                count += 1
        block.append(end)

        content = "\n".join(kept + block) + "\n"
        tmp = path + ".cfopt.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
        try:
            os.replace(tmp, path)
        except OSError as e:
            # Docker 单文件挂载（- /etc/hosts:/hosts/etc-hosts）时，
            # 挂载点是独立挂载点，跨挂载点 rename 会 EBUSY。
            # 此时退回原地写入：非原子，但这是唯一可行的方式。
            log(f"原子替换失败（{e.strerror or e}），改为原地写入")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            try:
                os.unlink(tmp)
            except OSError:
                pass
        log(f"已更新系统 hosts：{path}（{count} 条）")
    except PermissionError:
        log(f"系统 hosts 写入失败：权限不足（{path} 需要 root 或可写挂载）")
    except Exception as e:
        log(f"系统 hosts 写入失败：{e}")


def main():
    cfg = Config()
    cfg.validate()
    log(f"cfopt v{__version__} 启动")
    log(f"数据目录 {cfg.data_dir} · 运行模式 {cfg.mode}")

    # ---------------------------------------------------------- 多域名存储
    os.makedirs(cfg.data_dir, exist_ok=True)
    store = DomainStore(cfg.domains_file, log=log)

    # 向后兼容：老版本用环境变量配置单域名，升级后自动迁移成一条记录
    if cfg.target_host:
        store.ensure_from_env(cfg.target_host, cfg.colos, cfg.top_n,
                              cfg.per_net, cfg.interval)
    if not store.list():
        log(f"还没有任何域名。打开面板添加：http://<本机IP>:{cfg.http_port}/")

    # ---------------------------------------------------------- 扫描器
    scanner = Scanner(store, workers=cfg.workers, timeout=cfg.timeout, log=log,
                      sources=cfg.sources)
    log(f"社区优选源：{', '.join(cfg.sources) or '关闭'}")

    # ---------------------------------------------------------- 公网优选
    saas = SaasManager(SaasStore(cfg.saas_file, log=log),
                       domain_store=store, log=log)

    # ---------------------------------------------------------- DNS 服务
    dns = None
    if cfg.mode == "dns":
        host, port = cfg.dns_listen.rsplit(":", 1)
        dns = DnsServer(
            listen_host=host,
            listen_port=int(port),
            upstreams=cfg.upstreams,
            match_domains=[d.host for d in store.list()],
            get_ips=_make_resolver(store),
            log=log,
        )
        dns.start()
        log(f"上游 DNS：{', '.join(f'{h}:{p}' for h, p in cfg.upstreams)}")
        if not dns.ok:
            log("=" * 60)
            log("致命错误：DNS 服务未能启动")
            log(f"  {dns.udp_error or 'UDP 绑定超时'}")
            log("  排查：53 端口是否被占用（ss -lunp | grep :53）")
            log("=" * 60)
            if cfg.fail_fast:
                return 1

    # ---------------------------------------------------------- 扫描循环
    def scan_loop():
        # 首次启动：对所有还没结果的域名各扫一轮
        for d in store.enabled():
            if not d.last_scan_at or not d.ips:
                scanner.scan_one(d)
        write_hosts_all(cfg, store.list())

        scanner.start()
        # 扫描完成后同步 hosts：轮询比对时间戳，避免侵入 Scanner
        last_seen = {}
        while True:
            time.sleep(20)
            changed = False
            for d in store.list():
                stamp = d.last_scan_at
                if stamp and last_seen.get(d.id) != stamp:
                    last_seen[d.id] = stamp
                    changed = True
            if changed:
                write_hosts_all(cfg, store.list())
                # 公网优选的「本机测速」模式：按最新扫描结果差异更新 A 记录
                try:
                    saas.refresh_local()
                except Exception as e:
                    log(f"公网优选刷新失败：{e}")

    if not cfg.skip_scan:
        threading.Thread(target=scan_loop, daemon=True).start()
    else:
        log("SKIP_SCAN 已启用，不自动扫描")
        write_hosts_all(cfg, store.list())

    # ---------------------------------------------------------- Web 服务
    httpd = web.serve(cfg, store, scanner, saas=saas)
    log(f"管理界面 http://0.0.0.0:{cfg.http_port}/")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("收到中断，退出")
    finally:
        scanner.stop()
        if dns:
            dns.stop()
    return 0


def _make_resolver(store):
    """给 DnsServer 的多域名解析回调。

    按查询名查 store，返回该域名的优选 IP；查不到返回空列表，
    DnsServer 会自动回退上游，保证域名不会解析失败。
    """
    def resolve(qname=None):
        if qname is None:
            out = []
            for d in store.list():
                out.extend(d.get_ips())
            return out
        d = store.by_host(qname)
        return d.get_ips() if d else []

    return resolve


if __name__ == "__main__":
    sys.exit(main())
