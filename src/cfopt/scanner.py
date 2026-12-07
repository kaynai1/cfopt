# -*- coding: utf-8 -*-
"""多域名扫描调度。

每个域名独立线程、独立周期、独立网段缓存。
用"到期检查"而不是"每域名一个 sleep"，这样增删域名不需要重启。
"""
import threading
import time
import traceback

from .probe import CF_V4, expand_ranges, nets_from_results, scan
from .sources import fetch_candidates


class Scanner:
    def __init__(self, store, workers=200, timeout=3.0, log=print,
                 sources=None):
        self.store = store
        # 社区优选源名称列表；空列表 = 不用外部源，只扫网段
        self.sources = list(sources or [])
        self.workers = workers
        self.timeout = timeout
        self.log = log
        self._stop = threading.Event()
        self._running = {}          # domain_id -> bool，防止同一域名并发扫
        self._lock = threading.Lock()

    # ---------------------------------------------------------- 单域名扫描
    def scan_one(self, domain):
        """扫描一个域名。失败不影响其他域名。"""
        with self._lock:
            if self._running.get(domain.id):
                self.log(f"[{domain.host}] 已有扫描在进行，跳过")
                return
            self._running[domain.id] = True
        try:
            self._do_scan(domain)
        except Exception:
            err = traceback.format_exc(limit=2)
            domain.mark_failed(err)
            self.log(f"[{domain.host}] 扫描异常：{err}")
        finally:
            with self._lock:
                self._running.pop(domain.id, None)
            self.store.save()

    def _do_scan(self, domain):
        host = domain.host
        self.log(f"[{host}] 开始扫描，目标机房 {','.join(domain.colos)}")

        # 网段缓存必须和目标机房绑定。
        # 之前的 bug：缓存只按"当时命中的机房"生成，且一旦存在就永远只用它。
        # 结果是把机房从 NRT 改成 HKG 后，缓存里全是 NRT 的段，
        # 再怎么扫都只会看到 NRT/SIN/LAX，永远出不来 HKG。
        cache_colos = getattr(domain, "nets_colos", None) or []
        cache_valid = bool(domain.nets) and cache_colos == list(domain.colos)
        if domain.nets and not cache_valid:
            self.log(f"[{host}] 机房已变更（缓存来自 {','.join(cache_colos) or '未知'}），"
                     f"丢弃网段缓存，改为全量扫描")
            domain.nets = []

        cidrs = domain.nets if cache_valid else CF_V4
        fast = cache_valid
        ips = expand_ranges(cidrs, domain.per_net)

        # 社区优选源的 IP 追加为候选，和网段抽样的一起走同一套探测。
        # 拉取失败只会少一批候选，不影响扫描本身。
        extra_meta = {}
        if self.sources:
            try:
                extra, extra_meta = fetch_candidates(self.sources, log=self.log)
            except Exception as e:
                extra = []
                self.log(f"[{host}] 优选源拉取失败：{e}")
            seen = set(ips)
            added = [ip for ip in extra if ip not in seen]
            ips = added + ips
            if extra:
                self.log(f"[{host}] 优选源提供 {len(extra)} 个 IP，"
                         f"新增候选 {len(added)} 个")

        self.log(f"[{host}] {'快速' if fast else '全量'}扫描，"
                 f"{len(ips)} 个候选 IP")

        t0 = time.time()
        # 实时进度写进 domain，前端轮询就能看到百分比，
        # 不用干等十几分钟不知道卡在哪
        domain.set_progress(0, len(ips), 0)

        def on_progress(done, total, alive):
            domain.set_progress(done, total, alive)

        results = scan(ips, host, workers=self.workers,
                       timeout=self.timeout, progress=on_progress,
                       refine_top=20)
        domain.clear_progress()
        self.log(f"[{host}] 存活 {len(results)} 个，耗时 {time.time() - t0:.0f}s")

        if not results:
            domain.mark_failed("所有 IP 均不可达")
            return

        dist = {}
        for r in results:
            dist[r["colo"]] = dist.get(r["colo"], 0) + 1

        picked = [r for r in results if r["colo"] in domain.colos]
        if not picked:
            domain.mark_failed(
                f"无 {','.join(domain.colos)} 节点，实际分布 "
                f"{','.join(list(dist.keys())[:5])}")
            return

        picked.sort(key=lambda r: (r["connect_ms"], r["ttfb_ms"]))
        top = picked[: domain.top_n]
        new_ips = [r["ip"] for r in top]

        # 完整候选明细：命中机房的全部，按延迟排序。
        # 界面要靠它显示"扫到了哪些节点、各自延迟多少"，
        # 而不是只看到最终选中的两三个。
        nodes = []
        for r in picked:
            n = {"ip": r["ip"], "colo": r["colo"],
                 "connect_ms": round(r["connect_ms"], 1),
                 "ttfb_ms": round(r["ttfb_ms"], 1)}
            if r["ip"] in extra_meta:
                n["source"] = ",".join(extra_meta[r["ip"]])
            nodes.append(n)

        # 生成/更新网段缓存，并记下它对应的机房。
        # 每轮全量扫描后都刷新，避免缓存长期停留在过期网段上。
        nets = domain.nets
        if not fast:
            nets = []
            for colo in domain.colos:
                part = nets_from_results(results, colo, limit=100)
                if part:
                    nets.extend(part)
            if not nets:
                # 目标机房一个都没命中，退而记录命中数最多的机房
                top_colo = max(dist.items(), key=lambda kv: kv[1])[0]
                nets = nets_from_results(results, top_colo, limit=200)
            if nets:
                domain.nets_colos = list(domain.colos)
                self.log(f"[{host}] 记录 {len(nets)} 个网段（对应机房 "
                         f"{','.join(domain.colos)}）")

        domain.apply_scan(new_ips, dist, nets, nodes=nodes,
                          total_alive=len(results))
        self.log(f"[{host}] 命中 {len(picked)} 个 {','.join(domain.colos)} 节点，"
                 f"选中 " + ", ".join(
                     f"{r['ip']}({r['connect_ms']:.0f}ms)" for r in top))

    # ---------------------------------------------------------- 调度循环
    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        self.log("扫描调度器已启动")

    def _loop(self):
        while not self._stop.is_set():
            now = int(time.time())
            for d in self.store.enabled():
                if now - d.last_scan_at >= d.interval:
                    # 每个域名独立线程，互不阻塞
                    threading.Thread(target=self.scan_one, args=(d,),
                                     daemon=True).start()
                    # 错开一点，避免瞬间打出几百个并发
                    time.sleep(0.5)
            self._stop.wait(30)

    def trigger(self, domain):
        """手动触发，立即返回。"""
        threading.Thread(target=self.scan_one, args=(domain,),
                         daemon=True).start()

    def stop(self):
        self._stop.set()

    def is_running(self, domain_id):
        with self._lock:
            return bool(self._running.get(domain_id))
