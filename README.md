# cfopt

**按落地机房优选 Cloudflare 边缘 IP，并自动下发最优节点。**

解决一个具体问题：域名挂在 Cloudflare 后面（Tunnel / 普通代理），国内访问总被调度到 SJC、LAX 这些远端机房，延迟 180ms+。而 CF 明明有香港节点，只是没被选中。

本工具扫出所有**真正落在目标机房**的 IP，然后自动把最快的几个写进 `/etc/hosts`，并按周期持续维护。

## 为什么需要它

| | CloudflareSpeedTest | cfopt |
|---|---|---|
| 测延迟 | ✅ | ✅ |
| 测下载速度 | ✅ | ✅ |
| **识别落地机房** | ❌ 不显示 | ✅ 解析 `CF-RAY` |
| **按机房筛选** | ❌ | ✅ 只要 HKG |
| 测私有服务（403/522） | ⚠️ 会失败 | ✅ `CF-RAY` 头仍在 |
| 自动下发 | ❌ 手动改 | ✅ 写 hosts / DNS |
| 多域名管理 | ❌ | ✅ Web 面板 |

关键差异：CFST 给你一堆「80ms」的 IP，但你不知道哪个在香港。本工具直连 TLS 时读响应头里的 `CF-RAY`（形如 `a4ca4e02af43ec2b-HKG`，末段即机房），直接判定。

**即使服务返回 403/404/522，这个头依然存在**，所以能测 Access 保护的私有服务。

## 实测效果

测试环境：国内宽带 → Cloudflare Tunnel（回源到家用 NAS）

| 指标 | 默认解析（SJC） | 优选后（HKG） | 变化 |
|---|---|---|---|
| TCP 握手 | 187 ms | 60 ms | **-68%** |
| TTFB | 924 ms | 619 ms | -33% |
| 下载速度 | 1.35 MB/s | 5.29 MB/s | **+292%** |
| 全量扫描 | — | 248 s（11912 个候选） | 首轮之后约 30 s |

机房分布（5956 个 IP 抽样）：

```
LAX    1465 个
SJC     369 个
HKG     316 个   <-- 目标
SEA     170 个
LHR     122 个
```

## 两种部署方式

| | fpk（推荐，飞牛OS） | Docker |
|---|---|---|
| 安装方式 | 应用中心手动安装 | `docker compose up -d` |
| 依赖 | 只需 python312 运行时 | 需要 Docker |
| 网络要求 | 无需联网 | 需要能拉基础镜像 |
| 适合 | 飞牛OS 用户 | 任何 Linux |

### 方式一：飞牛 fpk（免 Docker）

```bash
# 从 Releases 下载 cfopt.fpk，然后在飞牛OS：
#   应用中心 → 手动安装 → 选择 cfopt.fpk
# 或命令行：
appcenter-cli install /path/to/cfopt.fpk
```

装完桌面出现「Cloudflare 优选」图标，点开即管理面板。

详见 [fpk/README-fpk.md](fpk/README-fpk.md)。

### 方式二：Docker

```bash
git clone https://github.com/kaynai1/cfopt.git
cd cfopt

# 本机模式（只改这台机器的 hosts）
docker compose -f docker-compose.single.yml up -d --build

# 或 DNS 模式（给其他设备提供解析）
docker compose up -d --build
```

打开 `http://你的NAS:8080/` 添加域名。

## 使用

不管哪种部署，流程都一样：

1. 打开管理面板（`http://NAS的IP:8080/`）
2. 填域名（必须已接入 Cloudflare 且开了小黄云）
3. 点「添加并扫描」
4. 等首轮扫描（约 4 分钟，页面显示实时进度）
5. 自动写入 hosts，之后每 6 小时自动维护

管理面板显示：

- **接入状态**：已接入 / 扫描中（带百分比）/ 未接入
- **当前下发**：IP + 机房 + 延迟
- **候选节点表**：全部命中节点按延迟排序，带对比条和「使用中」标记
- **机房分布**：HKG 316 / LAX 1465 等，命中机房高亮

## 公网优选（一键）

上面的 hosts / DNS 模式只能加速**你自己局域网**里的设备。如果你的 NAS 通过 Cloudflare Tunnel 对外，
国内访客（包括客户）经常被调度到 LAX / SJC，打开很慢。「公网优选」让**任何访客**访问穿透域名时都走优选 IP。

在面板首页点「公网优选（一键）→」，只需要填两样东西：

1. **Cloudflare API Token**（只保存在本机 `DATA_DIR/saas.json`，文件权限 600，页面只显示掩码，不写日志）
2. **穿透域名**，例如 `nas.ai7.kdns.fr`（必须是子域名）

可选：本地服务地址（不填则从隧道 ingress 自动查找；账户下有多个隧道时会让你下拉选择）、
优选目标（「社区优选域名」或「本机测速结果」）。然后点「保存并一键配置」。

### 原理

```
访客 ──DNS──▶ nas.example.com        灰云 CNAME（第一跳留在本 zone）
                └▶ cfopt-cdn.example.com   灰云 CNAME → 社区优选域名
                                           或 灰云 A 记录 → 本机测出的最优 IP
访客 ──HTTPS(SNI=nas.example.com)──▶ 优选 IP（如 HKG 机房的 CF 边缘）
                └▶ CF 按「自定义主机名」匹配 → 回退源 cfopt-origin.example.com（橙云）
                      └▶ <tunnel_id>.cfargotunnel.com ──隧道──▶ NAS 本地服务
```

为什么要多一层 `cfopt-cdn`：如果穿透域名直接 CNAME 到外部优选域名，CF 会把它判为「已迁出」（moved），
访问直接 403。第一跳必须留在 SaaS zone 内。

### 自动完成的步骤（每步可单独重试，重复执行不会重复创建）

| # | 步骤 | 说明 |
|---|---|---|
| 1 | 校验 | 验证 Token；按穿透域名逐级向上匹配 zone；探测三项权限，缺哪个一次列全；定位隧道与本地服务 |
| 2 | 回退源 | 建 `cfopt-origin.<zone>`（橙云 CNAME → 隧道），设置 fallback origin 并等待 active |
| 3 | 隧道 ingress | 在 catch-all **之前**插入穿透域名和回退源两条规则；已存在的不重复；**绝不删除你原有的规则** |
| 4 | 自定义主机名 | 创建（TXT / DV 证书），把所有权验证和证书验证 TXT 自动写进 DNS，等待主机名和证书都 active |
| 5 | 中间层 | 建 `cfopt-cdn.<zone>` 灰云记录：社区目标为 CNAME；本机测速为 3–5 条 A 记录，并随周期扫描**只增删差异** |
| 6 | 切换穿透域名 | 先把原记录（如橙云 CNAME → cfargotunnel）备份到本地，再改为灰云 CNAME → `cfopt-cdn` |
| 7 | 验证 | 用 DoH 解析穿透域名并读取 CF-RAY，显示访客实际落地机房（如 HKG） |

证书在第 4 步 active 之前，第 6 步不会执行，所以配置过程中现有访问不受影响。
TXT 验证慢时第 4 步会显示「等待中」，稍后点「继续」即可接着跑。

**一键还原**：按备份恢复穿透域名的原 DNS 记录，删除 cfopt 创建的记录（回退源 / 中间层 / 验证 TXT）、
自定义主机名和 ingress 规则，并把 fallback origin 恢复原样。你原有的规则和记录都保留。

### Token 权限

在 CF 面板 → 我的个人资料 → API 令牌 → 创建自定义令牌：

| 类型 | 权限 | 级别 |
|---|---|---|
| 区域 | DNS | 编辑 |
| 区域 | SSL 和证书 | 编辑（自定义主机名需要） |
| 账户 | Cloudflare Tunnel | 编辑 |

区域资源选穿透域名所在的 zone。另外该 zone 需先启用 Cloudflare for SaaS
（SSL/TLS → 自定义主机名；Free 计划需绑定付款方式，前 100 个主机名免费）。
隧道必须是**远程管理**（面板创建）的隧道，本地 `config.yml` 管理的隧道无法远程修改 ingress。

### 限制与风险

- **只优化访客 → CF 边缘这一段**。CF 边缘 → 隧道 → NAS 这段不受影响。
- **NAS 上行带宽是天花板**：访客下载速度不会超过你家宽带的上行，上传速度不会超过下行。
- **Free 计划单个请求上传上限 100MB**（CF 的请求体限制），大文件上传请用分片或局域网。
- **第三方优选域名可能停维护**：社区优选域名由个人维护，停了就会失效；可改用「本机测速结果」，或随时一键还原。
- **服务条款风险**：用自定义主机名 + 非官方 IP 调度属于非常规用法，可能被 Cloudflare 认定违反服务条款
  （尤其是大流量的非网页内容），存在被限制的风险，请自行评估。
- 本机测速模式下，cfopt 会把穿透域名加入首页的扫描列表，hosts 模式下本机也会写入该域名的优选 IP。

## 配置

| 变量 | 说明 | 默认 |
|---|---|---|
| `TARGET_HOST` | 初始域名（可留空，在面板添加） | 空 |
| `COLOS` | 目标机房，逗号分隔 | `HKG` |
| `MODE` | `hosts` 只改本机 / `dns` 提供解析 | `hosts` |
| `SYSTEM_HOSTS` | hosts 模式写入的文件 | `/etc/hosts` |
| `WORKERS` | 并发数 | `200` |
| `TIMEOUT` | 单 IP 超时（秒） | `3` |
| `INTERVAL` | 扫描周期（秒） | `21600` |
| `TOP_N` | 下发节点数 | `2` |
| `HTTP_PORT` | 面板端口 | `8080` |
| `DATA_DIR` | 数据目录 | `/data` |
| `SOURCES` | 社区优选源：`all` / `off` / 逗号分隔（`v2too,findping,777791,877774,090227,sinfan`）。源里的 IP 只作候选，仍需通过本机探测和机房筛选 | `all` |

常用机房：`HKG` 香港、`NRT` 东京、`SIN` 新加坡、`LAX` 洛杉矶、`SJC` 圣何塞。

## REST API

```bash
# 列出域名（含节点明细和进度）
curl -s http://localhost:8080/api/domains | jq

# 添加域名（自动触发扫描）
curl -X POST http://localhost:8080/api/domains \
  -H "Content-Type: application/json" \
  -d '{"host":"ai2.kdns.fr","colos":["HKG"],"top_n":2}'

# 立即重扫
curl -X POST http://localhost:8080/api/domains/<id>/scan

# 删除
curl -X DELETE http://localhost:8080/api/domains/<id>

# 健康检查（compose healthcheck 用）
curl -s http://localhost:8080/health

# 公网优选：查看配置与进度（Token 只返回掩码）
curl -s http://localhost:8080/api/saas | jq
# 公网优选：保存配置 / 执行（可带 from_step 从某步重入）/ 一键还原
# 写接口必须带 Content-Type: application/json；浏览器带 Origin 时须与 Host 一致
curl -X POST http://localhost:8080/api/saas/config -H "Content-Type: application/json" \
  -d '{"token":"<CF_API_TOKEN>","hostname":"nas.example.com","target_mode":"community","community_target":"cf.090227.xyz"}'
curl -X POST http://localhost:8080/api/saas/run -H "Content-Type: application/json" -d '{}'
curl -X POST http://localhost:8080/api/saas/restore -H "Content-Type: application/json" -d '{}'
```

## 命令行

```bash
cfopt scan -H ai2.kdns.fr -c HKG -n 8       # 扫描
cfopt nets --from-json scan.json -c HKG      # 提取网段
cfopt check -H ai2.kdns.fr --ips 1.2.3.4     # 查单个 IP 的机房
cfopt bench -H ai2.kdns.fr --ips 1.2.3.4     # 下载测速
cfopt verify -H ai2.kdns.fr -p 5353          # 验证 DNS 生效
cfopt serve                                   # 启动服务
```

## 性能说明

扫描速度取决于两个参数，这是实测调优的结果：

| 参数组合 | 单个死 IP 耗时 | 全量 11912 个 |
|---|---|---|
| timeout=4 + 重试 2 次 | 12.5 s | 约 13 分钟 |
| **timeout=3 + 不重试**（当前默认） | 3.0 s | **248 秒** |

重试对死 IP 是纯浪费（3 次都是超时）。为了不牺牲准确性，只对延迟最好的前 20 个复测一次，取较慢值，避免抖动快的节点被误选。

**首轮全量扫描后**会缓存 200 个目标机房网段，之后每轮只扫这些段，约 30 秒。

## 安全设计

核心原则：**任何情况下不能让域名解析挂掉**。

| 场景 | 行为 |
|---|---|
| 有缓存 | 直接用 |
| 无缓存 | DNS 先转发上游；扫描完自动切换 |
| 扫描失败 | 保留上次结果 |
| 从未扫出结果 | 回退上游，站点照常可访问 |
| 空 IP 列表 | **回退上游**，绝不返回空应答 |

最后一条是踩过的坑：早期版本无结果时返回 `ANCOUNT=0`，域名直接解析不了，站点打不开。现在有回归测试守着。

## 已知限制

**只影响本机**（hosts / DNS 模式）。写的是 `/etc/hosts`，其他设备访问同一域名时，走的仍是 Cloudflare 的 Anycast 调度，不会因为这台机器改了 hosts 而变快。需要让所有访客都变快，请用上面的「公网优选（一键）」。

**优化不了回源段**。访问者 → CF 边缘这段能优化；CF 边缘 → argotunnel → 你的 NAS 这段由 cloudflared 决定，跟解析哪个 IP 无关。实测这段有约 500ms 固定开销。

**测速网站看不到效果**。像 tcptest.cn 这类网站从公网发起请求，用公网 DNS 解析，拿到的永远是 CF 的原生 Anycast IP，跟你本机 hosts 无关。这是预期行为，不是 bug。

**扫描频率别太短**。高频 TLS 握手会被 CF 判定为探测行为。建议 ≥1 小时。

## 开发

```bash
git clone https://github.com/kaynai1/cfopt.git
cd cfopt

# 跑测试（113 项，不依赖外网；有代理时先 unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy）
PYTHONPATH=src python -m pytest -q

# 本地起服务
TARGET_HOST=ai2.kdns.fr DNS_LISTEN=127.0.0.1:5353 \
  HTTP_PORT=8080 DATA_DIR=./data PYTHONPATH=src python -m cfopt.main
```

代码结构：

```
src/cfopt/
├── probe.py     CF-RAY 解析、延迟测量、网段展开、CF 归属校验
├── dnssrv.py    DNS 服务：报文解析、A 记录构造、上游转发
├── store.py     多域名配置持久化
├── scanner.py   多域名扫描调度
├── web.py       Web 管理界面 + REST API
└── main.py      守护进程入口
fpk/            飞牛应用包（源码由 build-fpk.sh 从 src/ 同步）
```

## CI/CD

推送到 `main` 自动跑：lint → 3 OS × 3 Python 测试矩阵 → wheel → PyInstaller 4 平台 → 多架构 Docker 镜像推 GHCR。

打 tag（`v2.1.0`）自动创建 Release。

## License

MIT
