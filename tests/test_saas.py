# -*- coding: utf-8 -*-
"""公网优选（一键）测试：全部使用假的 Cloudflare API，不访问外网、不改任何线上 DNS。"""
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.parse

from cfopt.saas import (CFClient, CFError, PERM_DNS, PERM_SSL, PERM_TUNNEL,
                        SaasManager, SaasStore, candidate_zones,
                        insert_ingress, mask_token, remove_ingress)

ZONE = "ai7.kdns.fr"
ZID = "zone123"
ACC = "acc456"
TID = "11111111-2222-3333-4444-555555555555"
HOST = "nas." + ZONE


class FakeCF:
    """内存版 Cloudflare API，只实现 saas.py 用到的接口。"""

    def __init__(self, zones=None, tunnels=None, ingress=None, records=None,
                 denied=(), ssl_disabled=False, activate_after=1,
                 reject_custom_origin=False):
        self.zones = zones if zones is not None else [
            {"id": ZID, "name": ZONE, "account": {"id": ACC},
             "plan": {"name": "Free Website"}}]
        self.tunnels = tunnels if tunnels is not None else [
            {"id": TID, "name": "nas", "status": "healthy"}]
        self.config = {TID: {"ingress": ingress if ingress is not None else [
            {"hostname": HOST, "service": "http://192.168.10.6:5666"},
            {"hostname": "photo." + ZONE, "service": "http://192.168.10.6:8000",
             "originRequest": {"noTLSVerify": True}},
            {"service": "http_status:404"}], "warp-routing": {"enabled": False}}}
        self.records = {}
        self._n = 0
        for r in records if records is not None else [
                {"type": "CNAME", "name": HOST,
                 "content": f"{TID}.cfargotunnel.com", "proxied": True}]:
            self._add(dict(r))
        self.denied = set(denied)      # {"dns", "ssl", "tunnel"}
        self.ssl_disabled = ssl_disabled
        self.activate_after = activate_after
        self.reject_custom_origin = reject_custom_origin
        self.fallback = None
        self.fallback_polls = 0
        self.custom = {}
        self.calls = []
        self.lock = threading.Lock()

    def _add(self, r):
        self._n += 1
        r["id"] = f"rec{self._n}"
        r.setdefault("proxied", False)
        r.setdefault("ttl", 1)
        self.records[r["id"]] = r
        return r

    # transport(method, url, headers, body) -> (status, payload)
    def __call__(self, method, url, headers, body):
        with self.lock:
            assert headers["Authorization"].startswith("Bearer ")
            u = urllib.parse.urlparse(url)
            path = u.path.replace("/client/v4", "")
            q = dict(urllib.parse.parse_qsl(u.query))
            self.calls.append((method, path, q, body))
            return self.route(method, path, q, body)

    @staticmethod
    def ok(result, info=None):
        p = {"success": True, "errors": [], "result": result}
        if info is not None:
            p["result_info"] = info
        return 200, p

    @staticmethod
    def err(status, code, msg):
        return status, {"success": False, "errors": [{"code": code, "message": msg}],
                        "result": None}

    def denied_err(self):
        return self.err(403, 10000, "Authentication error")

    def route(self, method, path, q, body):
        if path == "/user/tokens/verify":
            return self.ok({"status": "active"})
        if path == "/zones":
            return self.ok([z for z in self.zones if z["name"] == q.get("name")],
                           {"total_pages": 1})
        m = re.match(r"^/zones/(\w+)/dns_records(?:/(\w+))?$", path)
        if m:
            if "dns" in self.denied:
                return self.denied_err()
            rid = m.group(2)
            if method == "GET":
                out = [r for r in self.records.values()
                       if ("name" not in q or r["name"] == q["name"]) and
                       ("type" not in q or r["type"] == q["type"])]
                return self.ok([dict(r) for r in out], {"total_pages": 1})
            if method == "POST":
                if body["type"] == "CNAME" and any(
                        r["name"] == body["name"] for r in self.records.values()):
                    return self.err(400, 81053, "record already exists")
                return self.ok(dict(self._add(dict(body))))
            if method == "PATCH":
                self.records[rid].update(body)
                return self.ok(dict(self.records[rid]))
            if method == "DELETE":
                if rid not in self.records:
                    return self.err(404, 81044, "not found")
                del self.records[rid]
                return self.ok({"id": rid})
        if re.match(r"^/zones/\w+/custom_hostnames", path):
            if "ssl" in self.denied:
                return self.denied_err()
            if self.ssl_disabled:
                return self.err(400, 1405, "SSL for SaaS is not enabled")
            return self.custom_route(method, path, q, body)
        m = re.match(r"^/accounts/(\w+)/cfd_tunnel(?:/([\w-]+)/configurations)?$", path)
        if m:
            if "tunnel" in self.denied:
                return self.denied_err()
            tid = m.group(2)
            if not tid:
                return self.ok(list(self.tunnels), {"total_pages": 1})
            if method == "GET":
                return self.ok({"tunnel_id": tid,
                                "config": json.loads(json.dumps(self.config[tid]))})
            if method == "PUT":
                self.config[tid] = body["config"]
                return self.ok({"tunnel_id": tid, "config": body["config"]})
        return self.err(404, 7003, f"no route {method} {path}")

    def custom_route(self, method, path, q, body):
        if path.endswith("/fallback_origin"):
            if method == "PUT":
                self.fallback = {"origin": body["origin"], "status": "pending_deployment"}
                self.fallback_polls = 0
                return self.ok(dict(self.fallback))
            if method == "GET":
                if not self.fallback:
                    return self.err(404, 1551, "no fallback origin")
                self.fallback_polls += 1
                if self.fallback_polls >= self.activate_after:
                    self.fallback["status"] = "active"
                return self.ok(dict(self.fallback))
            if method == "DELETE":
                self.fallback = None
                return self.ok({})
        m = re.match(r"^/zones/\w+/custom_hostnames(?:/(\w+))?$", path)
        cid = m.group(1)
        if method == "GET" and not cid:
            out = [c for c in self.custom.values()
                   if "hostname" not in q or c["hostname"] == q["hostname"]]
            return self.ok(out, {"total_pages": 1})
        if method == "POST":
            if self.reject_custom_origin and "custom_origin_server" in body:
                return self.err(400, 1418, "custom_origin_server not allowed")
            if body["hostname"] == ZONE:
                return self.err(403, 1417, "apex of own zone not allowed")
            cid = f"ch{len(self.custom) + 1}"
            self.custom[cid] = {
                "id": cid, "hostname": body["hostname"], "status": "pending",
                "custom_origin_server": body.get("custom_origin_server"),
                "ownership_verification": {
                    "type": "txt", "name": "_cf-custom-hostname." + body["hostname"],
                    "value": "own-token-abc"},
                "ssl": {"status": "pending_validation", "method": "txt",
                        "validation_records": [
                            {"txt_name": "_acme-challenge." + body["hostname"],
                             "txt_value": "acme-xyz"}]},
                "_polls": 0}
            return self.ok(self._pub(self.custom[cid]))
        if method == "GET" and cid:
            c = self.custom[cid]
            names = {r["name"]: r["content"] for r in self.records.values()
                     if r["type"] == "TXT"}
            ok = (names.get("_cf-custom-hostname." + c["hostname"]) == "own-token-abc"
                  and names.get("_acme-challenge." + c["hostname"]) == "acme-xyz")
            c["_polls"] += 1
            if ok and c["_polls"] >= self.activate_after:
                c["status"] = "active"
                c["ssl"]["status"] = "active"
            return self.ok(self._pub(c))
        if method == "DELETE":
            self.custom.pop(cid, None)
            return self.ok({"id": cid})
        return self.err(404, 7003, "no route")

    @staticmethod
    def _pub(c):
        return {k: v for k, v in json.loads(json.dumps(c)).items()
                if not k.startswith("_")}

    # 便于断言
    def at(self, name):
        return [r for r in self.records.values() if r["name"] == name]


class FakeDomain:
    def __init__(self, ips):
        self.ips = ips

    def get_ips(self):
        return list(self.ips)


class FakeDomainStore:
    def __init__(self, ips=None):
        self.d = {HOST: FakeDomain(ips or [])}

    def by_host(self, h):
        return self.d.get(h)

    def add(self, h, **kw):
        self.d[h] = FakeDomain([])
        return self.d[h]


class SaasBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.logs = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make(self, fake, mode="community", hostname=HOST, ips=None, **cfg):
        ss = SaasStore(os.path.join(self.tmp, "saas.json"), log=self.logs.append)
        ss.update_config(token="tok-SECRET-123456789", hostname=hostname,
                         target_mode=mode, community_target="cf.090227.xyz",
                         **cfg)
        self.domains = FakeDomainStore(ips)
        m = SaasManager(
            ss, domain_store=self.domains,
            client_factory=lambda t: CFClient(t, transport=fake),
            resolver=lambda h: ["104.16.1.1"],
            prober=lambda ip, h: {"colo": "HKG", "connect_ms": 30, "status": 200},
            sleep=lambda s: None, log=self.logs.append,
            poll_interval=0, poll_timeout=0.05)
        return m

    def step(self, m, name):
        return m.ss.state["steps"][name]


# ---------------------------------------------------------------------- 纯函数
class TestHelpers(unittest.TestCase):
    def test_candidate_zones(self):
        self.assertEqual(candidate_zones("nas.ai7.kdns.fr."),
                         ["nas.ai7.kdns.fr", "ai7.kdns.fr", "kdns.fr"])

    def test_mask_token(self):
        self.assertEqual(mask_token("abcd1234567890wxyz"), "abcd********wxyz")
        self.assertNotIn("567890", mask_token("abcd1234567890wxyz"))

    def test_insert_before_catch_all_and_idempotent(self):
        orig = [{"hostname": "a.x", "service": "http://1"},
                {"hostname": "b.x", "service": "http://2", "path": "/api"},
                {"service": "http_status:404"}]
        new, added = insert_ingress(orig, [{"hostname": "nas.x", "service": "http://3"},
                                           {"hostname": "a.x", "service": "http://9"}])
        self.assertEqual(added, ["nas.x"])
        self.assertEqual(new[:2], orig[:2], "原有规则必须原样保留且顺序不变")
        self.assertEqual(new[2]["hostname"], "nas.x")
        self.assertEqual(new[-1], {"service": "http_status:404"})
        again, added2 = insert_ingress(new, [{"hostname": "nas.x", "service": "http://3"}])
        self.assertEqual(added2, [])
        self.assertEqual(again, new)

    def test_insert_adds_catch_all_when_missing(self):
        new, _ = insert_ingress([{"hostname": "a.x", "service": "http://1"}],
                                [{"hostname": "n.x", "service": "http://2"}])
        self.assertEqual(new[-1], {"service": "http_status:404"})
        self.assertEqual(new[0]["hostname"], "a.x")

    def test_remove_only_named(self):
        rules = [{"hostname": "a.x", "service": "1"}, {"hostname": "n.x", "service": "2"},
                 {"service": "http_status:404"}]
        self.assertEqual(remove_ingress(rules, ["n.x"]),
                         [rules[0], rules[2]])

    def test_client_repr_hides_token(self):
        self.assertNotIn("SECRET", repr(CFClient("SECRET")))


# ---------------------------------------------------------------------- 流程
class TestVerify(SaasBase):
    def test_apex_rejected(self):
        fake = FakeCF()
        m = self.make(fake, hostname=ZONE)
        self.assertFalse(m.run())
        st = self.step(m, "verify")
        self.assertEqual(st["status"], "fail")
        self.assertIn("根域", st["msg"])
        self.assertIn("403", st["msg"])
        self.assertFalse([c for c in fake.calls if c[0] != "GET"], "拒绝时不能有写操作")

    def test_zone_matched_upwards(self):
        fake = FakeCF()
        fake.zones.append({"id": "other", "name": "kdns.fr", "account": {"id": ACC}})
        m = self.make(fake)
        self.assertTrue(m.run_step("verify"))
        self.assertEqual(m.ss.state["zone_id"], ZID, "应先命中最长的 zone")
        self.assertEqual(m.ss.state["account_id"], ACC)
        self.assertEqual(m.ss.state["tunnel_id"], TID)
        self.assertEqual(m.ss.state["local_service"], "http://192.168.10.6:5666")
        names = [c[2].get("name") for c in fake.calls if c[1] == "/zones"]
        self.assertEqual(names[0], HOST)

    def test_zone_not_found(self):
        m = self.make(FakeCF(zones=[]))
        self.assertFalse(m.run_step("verify"))
        self.assertIn("找不到", self.step(m, "verify")["msg"])

    def test_permission_missing_lists_all(self):
        m = self.make(FakeCF(denied={"ssl", "tunnel"}))
        self.assertFalse(m.run_step("verify"))
        msg = self.step(m, "verify")["msg"]
        self.assertIn("权限不足", msg)
        self.assertIn(PERM_SSL, msg)
        self.assertIn(PERM_TUNNEL, msg)
        self.assertNotIn(PERM_DNS, msg)
        self.assertNotIn("SECRET", msg)

    def test_permission_error_on_write_step(self):
        fake = FakeCF()
        m = self.make(fake)
        self.assertTrue(m.run_step("verify"))
        fake.denied.add("dns")
        self.assertFalse(m.run_step("origin"))
        self.assertIn(PERM_DNS, self.step(m, "origin")["msg"])

    def test_saas_not_enabled_hint(self):
        m = self.make(FakeCF(ssl_disabled=True))
        self.assertFalse(m.run_step("verify"))
        self.assertIn("Cloudflare for SaaS", self.step(m, "verify")["msg"])

    def test_multiple_tunnels_need_choice(self):
        fake = FakeCF(records=[], tunnels=[{"id": TID, "name": "nas"},
                                           {"id": "t2", "name": "vps"}])
        m = self.make(fake)
        self.assertFalse(m.run_step("verify"))
        st = self.step(m, "verify")
        self.assertEqual(st["status"], "need_input")
        self.assertEqual(st["need_input"]["field"], "tunnel_id")
        self.assertEqual(len(st["need_input"]["options"]), 2)
        m.ss.update_config(tunnel_id=TID)
        self.assertTrue(m.run_step("verify"))

    def test_tunnel_detected_from_existing_cname(self):
        fake = FakeCF(tunnels=[{"id": "t0", "name": "x"}, {"id": TID, "name": "nas"}])
        m = self.make(fake)
        self.assertTrue(m.run_step("verify"))
        self.assertEqual(m.ss.state["tunnel_id"], TID)


class TestFullFlow(SaasBase):
    def test_community_full_flow_and_restore(self):
        fake = FakeCF()
        orig_ingress = json.loads(json.dumps(fake.config[TID]["ingress"]))
        orig_rec = dict(fake.at(HOST)[0])
        m = self.make(fake)
        self.assertTrue(m.run(), m.ss.state.get("steps"))

        # 回退源：橙云 CNAME → 隧道，fallback origin 已设置
        o = fake.at("cfopt-origin." + ZONE)
        self.assertEqual(len(o), 1)
        self.assertTrue(o[0]["proxied"])
        self.assertEqual(o[0]["content"], f"{TID}.cfargotunnel.com")
        self.assertEqual(fake.fallback["origin"], "cfopt-origin." + ZONE)

        # ingress：原规则保留，新规则在 catch-all 之前，没有重复
        ing = fake.config[TID]["ingress"]
        self.assertEqual(ing[-1], {"service": "http_status:404"})
        for r in orig_ingress[:-1]:
            self.assertIn(r, ing)
        hosts = [r.get("hostname") for r in ing]
        self.assertEqual(hosts.count(HOST), 1)
        self.assertEqual(hosts.count("cfopt-origin." + ZONE), 1)
        self.assertEqual(fake.config[TID]["warp-routing"], {"enabled": False})

        # 自定义主机名 + TXT 自动写入
        self.assertEqual(len(fake.custom), 1)
        ch = list(fake.custom.values())[0]
        self.assertEqual(ch["status"], "active")
        self.assertEqual(ch["custom_origin_server"], "cfopt-origin." + ZONE)
        self.assertEqual(fake.at("_cf-custom-hostname." + HOST)[0]["content"], "own-token-abc")
        self.assertEqual(fake.at("_acme-challenge." + HOST)[0]["content"], "acme-xyz")

        # 中间层：灰云 CNAME → 社区域名
        cdn = fake.at("cfopt-cdn." + ZONE)
        self.assertEqual([(r["type"], r["content"], r["proxied"]) for r in cdn],
                         [("CNAME", "cf.090227.xyz", False)])

        # 穿透域名：灰云 CNAME → 中间层，原记录已备份
        pt = fake.at(HOST)
        self.assertEqual([(r["type"], r["content"], r["proxied"]) for r in pt],
                         [("CNAME", "cfopt-cdn." + ZONE, False)])
        bk = m.ss.state["passthrough_backup"]
        self.assertEqual(bk[0]["content"], orig_rec["content"])
        self.assertTrue(bk[0]["proxied"])

        # 验证结果
        self.assertEqual(m.ss.state["check"]["colo"], "HKG")

        # 再跑一遍：幂等，不新增任何东西
        n_rec, n_ch = len(fake.records), len(fake.custom)
        posts_before = sum(1 for c in fake.calls if c[0] == "POST")
        puts_before = sum(1 for c in fake.calls if c[0] == "PUT")
        self.assertTrue(m.run(from_step="verify"))
        self.assertEqual(len(fake.records), n_rec)
        self.assertEqual(len(fake.custom), n_ch)
        self.assertEqual(sum(1 for c in fake.calls if c[0] == "POST"), posts_before)
        self.assertEqual(sum(1 for c in fake.calls if c[0] == "PUT"), puts_before)
        self.assertEqual(m.ss.state["passthrough_backup"][0]["content"],
                         orig_rec["content"], "重入不能覆盖备份")

        # 一键还原
        self.assertTrue(m.restore(), m.ss.state.get("restore"))
        pt = fake.at(HOST)
        self.assertEqual(len(pt), 1)
        self.assertEqual((pt[0]["type"], pt[0]["content"], pt[0]["proxied"]),
                         ("CNAME", orig_rec["content"], True))
        self.assertEqual(fake.at("cfopt-origin." + ZONE), [])
        self.assertEqual(fake.at("cfopt-cdn." + ZONE), [])
        self.assertEqual(fake.at("_acme-challenge." + HOST), [])
        self.assertEqual(fake.at("_cf-custom-hostname." + HOST), [])
        self.assertEqual(fake.custom, {})
        self.assertIsNone(fake.fallback)
        self.assertEqual(fake.config[TID]["ingress"], orig_ingress,
                         "还原后 ingress 必须与原来完全一致")
        self.assertFalse(m.ss.public()["has_changes"])

    def test_ingress_added_when_host_absent(self):
        ingress = [{"hostname": "photo." + ZONE, "service": "http://192.168.10.6:8000"},
                   {"service": "http_status:404"}]
        fake = FakeCF(ingress=ingress, records=[])
        m = self.make(fake, local_service="http://192.168.10.6:5666")
        self.assertTrue(m.run())
        ing = fake.config[TID]["ingress"]
        self.assertEqual(ing[0], ingress[0])
        self.assertIn({"hostname": HOST, "service": "http://192.168.10.6:5666"}, ing)
        # 原来没有记录：还原后也应没有记录、ingress 恢复原样
        self.assertEqual(m.ss.state["passthrough_backup"], [])
        self.assertTrue(m.restore())
        self.assertEqual(fake.at(HOST), [])
        self.assertEqual(fake.config[TID]["ingress"], ingress)

    def test_local_mode_a_records_and_diff(self):
        fake = FakeCF()
        m = self.make(fake, mode="local", ips=["1.1.1.1", "1.0.0.1", "104.16.0.1",
                                                "104.16.0.2"], local_top=3)
        self.assertTrue(m.run(), m.ss.state.get("steps"))
        cdn = fake.at("cfopt-cdn." + ZONE)
        self.assertEqual(sorted(r["content"] for r in cdn),
                         ["1.0.0.1", "1.1.1.1", "104.16.0.1"])
        self.assertTrue(all(r["type"] == "A" and not r["proxied"] for r in cdn))

        # 扫描结果变化：只增删差异
        self.domains.d[HOST].ips = ["1.1.1.1", "104.16.9.9", "1.0.0.1"]
        deletes = sum(1 for c in fake.calls if c[0] == "DELETE")
        self.assertEqual(m.refresh_local(), (1, 1))
        self.assertEqual(sum(1 for c in fake.calls if c[0] == "DELETE"), deletes + 1)
        self.assertEqual(sorted(r["content"] for r in fake.at("cfopt-cdn." + ZONE)),
                         ["1.0.0.1", "1.1.1.1", "104.16.9.9"])
        # 没变化时不发写请求
        n = len(fake.calls)
        self.assertEqual(m.refresh_local(), (0, 0))
        self.assertFalse([c for c in fake.calls[n:] if c[0] != "GET"])

        # 切到社区目标：A 记录被替换为 CNAME
        m.ss.update_config(target_mode="community")
        self.assertTrue(m.run_step("cdn"))
        self.assertEqual([(r["type"], r["content"]) for r in fake.at("cfopt-cdn." + ZONE)],
                         [("CNAME", "cf.090227.xyz")])
        self.assertIsNone(m.refresh_local(), "社区模式下不刷新 A 记录")

    def test_local_mode_waits_without_scan(self):
        m = self.make(FakeCF(), mode="local", ips=[])
        self.assertFalse(m.run())
        self.assertEqual(self.step(m, "cdn")["status"], "wait")

    def test_custom_hostname_pending_then_retry(self):
        fake = FakeCF(activate_after=10 ** 6)
        m = self.make(fake)
        self.assertFalse(m.run())
        # 回退源一直 pending
        self.assertEqual(self.step(m, "origin")["status"], "wait")
        fake.activate_after = 1
        self.assertTrue(m.run())  # 从第一个步骤重入
        self.assertEqual(len(fake.custom), 1)
        self.assertEqual(len(fake.at("cfopt-origin." + ZONE)), 1)

    def test_txt_wait_does_not_touch_passthrough(self):
        fake = FakeCF()
        m = self.make(fake)
        for s in ("verify", "origin", "ingress"):
            self.assertTrue(m.run_step(s))
        fake.activate_after = 10 ** 6
        self.assertFalse(m.run(from_step="custom_hostname"))
        self.assertEqual(self.step(m, "custom_hostname")["status"], "wait")
        # TXT 已写入，但穿透域名仍是原来的橙云记录（证书没好之前绝不切流量）
        self.assertEqual(len(fake.at("_acme-challenge." + HOST)), 1)
        self.assertTrue(fake.at(HOST)[0]["proxied"])
        self.assertNotIn("passthrough_backup", m.ss.state)

    def test_custom_origin_rejected_falls_back(self):
        fake = FakeCF(reject_custom_origin=True)
        m = self.make(fake)
        self.assertTrue(m.run())
        ch = list(fake.custom.values())[0]
        self.assertIsNone(ch["custom_origin_server"])
        self.assertIn("回退源", self.step(m, "custom_hostname")["msg"])

    def test_refuses_to_overwrite_foreign_cdn_record(self):
        fake = FakeCF(records=[
            {"type": "CNAME", "name": HOST, "content": f"{TID}.cfargotunnel.com",
             "proxied": True},
            {"type": "A", "name": "cfopt-cdn." + ZONE, "content": "9.9.9.9"}])
        m = self.make(fake)
        self.assertFalse(m.run())
        self.assertEqual(self.step(m, "cdn")["status"], "fail")
        self.assertEqual(fake.at("cfopt-cdn." + ZONE)[0]["content"], "9.9.9.9")
        self.assertTrue(fake.at(HOST)[0]["proxied"])

    def test_preexisting_fallback_origin_restored(self):
        fake = FakeCF()
        fake.fallback = {"origin": "old-origin." + ZONE, "status": "active"}
        m = self.make(fake)
        self.assertTrue(m.run())
        self.assertTrue(m.restore())
        self.assertEqual(fake.fallback["origin"], "old-origin." + ZONE)


class TestStore(SaasBase):
    def test_token_masked_and_persisted(self):
        path = os.path.join(self.tmp, "saas.json")
        ss = SaasStore(path, log=lambda m: None)
        ss.update_config(token="tok-SECRET-123456789", hostname="NAS.ai7.kdns.fr.")
        pub = json.dumps(SaasStore(path, log=lambda m: None).public())
        self.assertNotIn("SECRET", pub)
        self.assertIn("nas.ai7.kdns.fr", pub)
        if os.name == "posix":
            self.assertEqual(os.stat(path).st_mode & 0o077, 0, "saas.json 不应被其他用户读取")
        # 空 token 表示不修改
        ss.update_config(token="", hostname="nas.ai7.kdns.fr")
        self.assertEqual(ss.config["token"], "tok-SECRET-123456789")

    def test_token_never_logged(self):
        fake = FakeCF(denied={"dns", "ssl", "tunnel"})
        m = self.make(fake)
        m.run()
        self.assertFalse([l for l in self.logs if "SECRET" in l])

    def test_hostname_change_requires_restore(self):
        fake = FakeCF()
        m = self.make(fake)
        self.assertTrue(m.run())
        from cfopt.saas import SaasError
        with self.assertRaises(SaasError):
            m.ss.update_config(hostname="other." + ZONE)


# ---------------------------------------------------------------------- Web
class TestSaasWeb(SaasBase):
    def setUp(self):
        super().setUp()
        from http.server import ThreadingHTTPServer
        from cfopt import web
        from cfopt.main import Config
        cfg = Config()
        cfg.data_dir = self.tmp
        self.fake = FakeCF()
        self.m = self.make(self.fake)
        self.m.ss.config["hostname"] = "nas.<b>x</b>.fr"  # 测试转义
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        web.Handler.cfg = cfg
        web.Handler.saas = self.m
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        from cfopt import web
        web.Handler.saas = None
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def req(self, method, path, body=None, headers=None):
        import urllib.request
        import urllib.error
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                   data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_page_escapes_and_masks(self):
        status, body = self.req("GET", "/saas")
        self.assertEqual(status, 200)
        self.assertIn("公网优选", body)
        self.assertNotIn("<b>x</b>", body)
        self.assertIn("&lt;b&gt;", body)
        self.assertNotIn("SECRET", body)
        self.assertIn("cf.090227.xyz", body)

    def test_api_get_masks_token(self):
        status, body = self.req("GET", "/api/saas")
        self.assertEqual(status, 200)
        self.assertNotIn("SECRET", body)
        self.assertTrue(json.loads(body)["config"]["has_token"])

    def test_post_requires_json(self):
        status, _ = self.req("POST", "/api/saas/config", {"hostname": HOST},
                             headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)

    def test_post_rejects_cross_origin(self):
        status, _ = self.req("POST", "/api/saas/config", {"hostname": HOST},
                             headers={"Content-Type": "application/json",
                                      "Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    def test_post_same_origin_ok(self):
        status, body = self.req("POST", "/api/saas/config",
                                {"hostname": HOST, "target_mode": "local", "local_top": 4},
                                headers={"Content-Type": "application/json",
                                         "Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.m.ss.config["target_mode"], "local")
        self.assertEqual(self.m.ss.config["local_top"], 4)

    def test_post_validates_input(self):
        h = {"Content-Type": "application/json"}
        self.assertEqual(self.req("POST", "/api/saas/config",
                                  {"local_service": "192.168.1.1:80"}, h)[0], 400)
        self.assertEqual(self.req("POST", "/api/saas/config",
                                  {"cdn_label": "a.b"}, h)[0], 400)
        self.assertEqual(self.req("POST", "/api/saas/run",
                                  {"from_step": "nope"}, h)[0], 400)

    def test_run_and_restore_via_api(self):
        import time
        h = {"Content-Type": "application/json"}
        self.m.ss.config["hostname"] = HOST
        self.assertEqual(self.req("POST", "/api/saas/run", {}, h)[0], 200)
        for _ in range(200):
            if not self.m.busy:
                break
            time.sleep(0.02)
        self.assertEqual(self.m.ss.state["steps"]["check"]["status"], "ok")
        _, body = self.req("GET", "/saas")
        self.assertIn("HKG", body)
        self.assertEqual(self.req("POST", "/api/saas/restore", {}, h)[0], 200)
        for _ in range(200):
            if not self.m.busy:
                break
            time.sleep(0.02)
        self.assertEqual(self.m.ss.state["restore"]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
