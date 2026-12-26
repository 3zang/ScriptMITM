# ScriptMitm

基于 CVE-2026-114015 畸形叶证书链与持久化 Root CA 两种模式的透明 HTTPS 网关、流量观测和 JavaScript 请求/响应改写控制台。

> 仅用于你拥有或已获得明确授权的设备和网络。不要把网关暴露到公网，也不要截获他人流量。

## 架构

```text
iPhone / 局域网设备
        │  默认网关改为 192.168.0.200，不配置 HTTP 代理
        ▼
Docker macvlan 容器（192.168.0.200，容器内 eth0）
        │  nftables / iptables PREROUTING：TCP 80/443 redirect，UDP 80/443 drop（强制 QUIC 回退 TCP）
        ▼
透明代理 15080 / 15443
        │  SO_ORIGINAL_DST + ClientHello SNI
        ▼
向真实站点获取并正常校验证书链
        │
        ├─ CERT_MODE=rootca（默认）：
        │  [ScriptMitm Root CA 动态签发的普通叶证书]
        ├─ CERT_MODE=malformed（兼容旧模式）：
        │  [CVE-2026-114015 畸形叶证书, 真实目标站点叶证书, 真实中间证书...]
        │
        ▼
JavaScript 请求规则 → 正常 TLS 访问上游 → JavaScript 响应规则 → 返回客户端
```

核心特性：

- iPhone 只需把 Wi-Fi 的网关/路由器改为 `192.168.0.200`，无需配置 HTTP 代理。
- 自动识别透明重定向前的目标地址和 HTTPS SNI。
- 当 HTTPS 连接使用裸 IP（没有域名 SNI）时，保留真实 IP，并从上游证书 CN/SAN 推断、标注域名；控制台顶栏“推断域名”开关可关闭该展示（持久化到 `data/settings.json`），关闭后显示真实 Host/IP，原始证书 CN/SAN 仍可在 Flow 详情查看。
- 默认使用持久化 Root CA 按 SNI 动态签发普通叶证书，解决严格 TLS 客户端拒绝畸形叶证书链导致的“安全连接失败”；上游证书始终按系统 CA 正常校验。保留 `CERT_MODE=malformed` 作为兼容模式。
- Web 控制台查看所有 Flow、TLS 信息、规则命中、脚本日志、请求/响应头和 Body，并支持按源 IP 聚合客户端设备。
- 网络请求列表支持按域名合并收纳，分组可展开/收起，也可通过“域名分组”开关恢复平铺列表。
- JavaScript 规则工作区支持规则文件夹、脚本代码高亮、自动补全、规则测试和运行日志分栏。
- 内置“京东去广告（Loon 复刻）”脚本模板，可在新建规则时载入。
- 支持按域名、正则、方法、路径和客户端 CIDR 匹配的 JavaScript 规则。
- 支持请求/响应头与 Body 修改、JSON 改写、直接伪造响应、阻止后续规则。
- 支持自动、白天、夜间三种控制台主题；推断域名开关持久化到 `data/settings.json`。
- 默认脱敏 `authorization`、`cookie`、`set-cookie`、`proxy-authorization`；可在受控环境中关闭脱敏以显示原始值。
- 上游证书获取或 MITM 失败时默认透传，不破坏原有连接。

## 目录

```text
cmd/scriptmitmd/            程序入口
internal/certchain/         Root CA、畸形叶证书与真实上游证书链
internal/config/            环境变量配置
internal/dataplane/         nftables / iptables、透明重定向目标地址
internal/proxy/             HTTP/HTTPS 透明代理
internal/rules/             Goja JavaScript 规则引擎
internal/flow/              Flow 存储和 WebSocket 事件
web/                        登录、API、WebSocket、内嵌静态前端
deploy/nftables.conf        容器内 nftables 表参考
scripts/setup-macvlan.sh    在 Docker 宿主机创建 macvlan 网络
scripts/build-push.sh       构建和推送镜像
scripts/run-local.sh        启动 Compose 服务
```

## 网络前提

- Docker 宿主机是 Linux，macvlan 父网卡是有线网卡 `eno1`。
- 局域网：`192.168.0.0/24`，路由器：`192.168.0.1`。
- 容器静态 IP：`192.168.0.200`，必须在路由器 DHCP 池外或做 DHCP 保留。
- iPhone 示例 IP：`192.168.0.60`。
- 路由器/AP 不要开启客户端隔离（Client Isolation / AP Isolation）。
- 宿主机上的 macvlan 父网卡必须是 `eno1`；**容器内部接口是 `eth0`，不要把 `LAN_IFACE` 改成 `eno1`**。
- 如果宿主机也需要访问 `http://192.168.0.200:8080`，需要开启 host shim，脚本默认使用 `192.168.0.201/32`，该地址不能被其他设备占用。
- CentOS 7 使用内核 3.10，不支持现代 nftables NAT，必须使用 `iptables` 数据面。

## 快速部署

### 1. 准备配置

在 Linux Docker 宿主机上进入项目目录：

```bash
cp .env.example .env
chmod +x scripts/*.sh
```

建议编辑 `.env`：

```dotenv
ADMIN_PASSWORD=换成一个强密码
SESSION_SECRET=换成一个足够长的随机字符串
```

也可以留空，首次启动会在 `data/admin-password` 和 `data/session-secret` 自动生成。`data/` 内含私钥和管理员密码，禁止提交或公开。

CentOS 7 部署时，把数据面明确设为 iptables，避免启动时尝试不可用的 nftables：

```dotenv
DATAPLANE=iptables
```

证书模式默认使用 Root CA：

```dotenv
CERT_MODE=rootca
```

`rootca` 需要每台被拦截设备安装并完全信任控制台提供的 Root CA。只有明确需要旧行为且客户端能接受畸形叶证书链时，才设置为 `CERT_MODE=malformed`。

### 2. 创建 macvlan 网络

```bash
sudo ./scripts/setup-macvlan.sh
```

脚本会：

- 检查 `eno1` 和 Docker；
- 打开 `eno1` 的 promiscuous 模式；
- 创建外部 Docker macvlan 网络 `lan`：
  - subnet `192.168.0.0/24`
  - gateway `192.168.0.1`
  - parent `eno1`
  - 预留 `192.168.0.201` 给宿主机 shim；
- 根据 `DATAPLANE` 和宿主机内核加载对应 NAT 内核模块。

如果要从 Docker 宿主机本机访问容器 Web 控制台：

```bash
sudo ENABLE_HOST_SHIM=1 ./scripts/setup-macvlan.sh
```

然后访问 `http://192.168.0.200:8080`。其他局域网设备不需要 shim。

### CentOS 7 说明

CentOS 7 的内核版本通常是 `3.10.x`，没有现代 `nf_tables` NAT 支持。部署时请确保：

1. `.env` 中设置 `DATAPLANE=iptables`；
2. 宿主机已加载 legacy iptables 模块：

```bash
sudo modprobe ip_tables iptable_filter iptable_nat iptable_raw nf_conntrack nf_conntrack_ipv4 nf_nat xt_REDIRECT
```

3. 执行 `sudo ./scripts/setup-macvlan.sh` 时脚本会读取 `.env` 中的 `DATAPLANE` 并加载对应模块；
4. 启动后日志应出现 `transparent gateway dataplane: iptables (legacy)`；
5. 如果路由器开启了 IPv6/RA，iPhone 会优先走 IPv6 并绕过 IPv4 网关，请在路由器关闭 LAN IPv6，或在 iPhone 侧禁用 IPv6。

修改 `.env` 后必须重新创建容器才能生效，不要只执行 `docker restart`：

```bash
docker compose up -d --no-build --force-recreate
```

CentOS 7 上如果只有旧版 Compose，可以把下文命令中的 `docker compose` 换成 `docker-compose`。

### 3. 启动容器

CentOS 7 推荐直接拉取已发布镜像，不要求在宿主机编译：

```bash
docker compose pull
docker compose up -d --no-build
```

旧版 Compose 使用：

```bash
docker-compose pull
docker-compose up -d --no-build
```

需要在本机重新构建时再执行 `./scripts/run-local.sh`。

查看日志和数据面规则：

```bash
docker logs -f scriptmitm

# nftables 后端
docker exec scriptmitm nft list table inet scriptmitm

# iptables 后端（CentOS 7）
docker exec scriptmitm iptables-legacy -t nat -L SCRIPTMITM_PRE -n -v
docker exec scriptmitm iptables-legacy -t nat -L SCRIPTMITM_POST -n -v
```

日志中应出现 `transparent gateway dataplane: nftables` 或 `transparent gateway dataplane: iptables (legacy)`。如果出现 `transparent gateway setup incomplete`，说明数据面或 sysctl 没有生效，先不要继续使用，按日志排查容器权限和宿主机内核模块。确认正常后可在 `.env` 设置 `STRICT_NETWORK_SETUP=true`，让启动失败时直接退出。

默认账号 `admin`。如果 `.env` 没有设置 `ADMIN_PASSWORD`：

```bash
cat data/admin-password
```

### 4. 配置 iPhone

在 iPhone 的 Wi-Fi 详情中把路由器/网关改为 `192.168.0.200`，HTTP 代理保持“关闭”。

iOS 在修改路由器时通常会要求手动填写 IP 和子网掩码；这种情况下填写同网段地址即可，例如：

```text
IP 地址：192.168.0.60
子网掩码：255.255.255.0
路由器：192.168.0.200
HTTP 代理：关闭
DNS：192.168.0.1（或保留原来的 DNS）
```

iPhone 保留路由器 DNS（`192.168.0.1`）时，DNS 查询本身不会经过透明代理，但后续 HTTP/HTTPS 连接仍会走网关；需要代理 DNS 时把 DNS 改为外部地址，或后续单独增加 DNS 拦截。透明拦截不需要配置 HTTP 代理。

如果修改网关后设备无法联网，优先关闭路由器的 IPv6 / RA。iOS 可能优先通过 IPv6 访问公网，从而绕过只拦截 IPv4 的透明网关。

### 关于“安装并信任证书”和解密范围

默认 `CERT_MODE=rootca` 会生成并持久化一个项目专属 Root CA，按客户端 ClientHello 中的 SNI 动态签发普通服务器叶证书。Root CA 私钥只保存在 `data/rootca-key.pem`，不会通过 Web 控制台暴露。

在 iPhone 上安装并完全信任 Root CA：

1. 用 Safari 打开控制台 `http://192.168.0.200:8080` 并登录；
2. 在“概览 → HTTPS 解密证书”点击“下载 iPhone 描述文件”；
3. 进入 iPhone“设置 → 已下载描述文件”，安装 `ScriptMitm Root CA`；
4. 进入“设置 → 通用 → 关于本机 → 证书信任设置”，打开 `ScriptMitm Root CA` 的完全信任；
5. 重新打开之前报 TLS 错误的 App 测试。

Root CA 相关文件位于 `data/rootca-key.pem`、`data/rootca-cert.pem` 和 `data/rootca-cert.der`。删除或重建这些文件会导致所有已安装设备必须重新安装并信任新 CA。控制台提供的是公钥证书和 iOS `.mobileconfig`，不会提供私钥。

`CERT_MODE=malformed` 保留旧的 `CVE-2026-114015 畸形叶证书 + 真实目标站点证书链` 行为，不需要安装 Root CA，但严格 TLS 客户端、独立 TLS 栈或已修复该漏洞的系统可能拒绝连接并显示“安全连接失败”。生产使用建议保持 `CERT_MODE=rootca`。

即使安装并完全信任 Root CA，也不能解密所有流量。当前透明网关只处理经过 `192.168.0.200` 的 **IPv4 TCP 80/443**：

- IPv6 流量如果仍走路由器默认路由，会绕过网关，必须关闭路由器/iPhone 的 IPv6 或另建 IPv6 透明网关；
- UDP 80/443（QUIC/HTTP/3）当前被丢弃以强制回退 TCP；
- 非 80/443 端口、非 HTTP/TLS 协议和 DNS 查询本身不在解析范围内；
- Certificate Pinning、ECH、TLS 握手失败或上游不可达时无法正常解密，默认按配置透传；
- 裸 IP/无域名 SNI、部分系统守护进程和支付/安全类 App 可能绕过或拒绝 MITM；
- 透明拦截还要求客户端流量确实经过容器网关，且容器数据面和上游 NAT 正常。

### 5. 构建和推送镜像

本机需要 Docker，并先登录目标镜像仓库：

```bash
docker login ghcr.io
./scripts/build-push.sh ghcr.io/<owner>/scriptmitm:latest --push
```

Docker Hub 示例：

```bash
docker login
./scripts/build-push.sh <dockerhub-user>/scriptmitm:latest --push
```

只构建不推送：

```bash
./scripts/build-push.sh scriptmitm:local
```

也可以不安装本机 Docker：把仓库推送到 GitHub 后，在 Actions 中运行 `Build and publish container` 工作流。推送到 `main` / `master` 或 `v*` 标签时会自动构建并推送：

```text
ghcr.io/3zang/scriptmitm:latest
```

工作流文件：`.github/workflows/docker-publish.yml`。

推送后，在目标机器 `.env` 中设置：

```dotenv
IMAGE=ghcr.io/3zang/scriptmitm:latest
```

然后：

```bash
docker compose pull
docker compose up -d
```

macvlan 网络必须先通过 `sudo ./scripts/setup-macvlan.sh` 创建。

## Web 控制台

启动容器后访问 `http://192.168.0.200:8080`。控制台默认使用明文 HTTP，适合受控局域网；不要把 8080 暴露到公网，跨网访问请放在受控 VPN 或 HTTPS 反向代理后。登录后左侧导航包含“概览”“网络请求”“设备”和可展开的“JS 规则”。

### 顶部工具栏

- **推断域名**：控制裸 IP 请求是否使用上游证书 CN/SAN 推断出的域名展示；设置由服务端保存到 `data/settings.json`，默认开启。
- **主题**：支持 `自动`、`白天`、`夜间`，登录页和登录后的顶栏都可切换。
- **实时连接**：显示控制台 WebSocket 连接状态，断开后会自动重连。
- **刷新**：重新加载当前页面的数据和状态。

### 概览

概览页展示当前网关和运行情况：

- 统计卡片：捕获请求数、活跃设备数、已保存的 JS 规则数、当前 WebSocket 控制台连接数。
- 网关信息：容器 IP、容器网卡、局域网段、上游网关、拦截客户端网段、HTTP/HTTPS 透明监听端口。
- 运行状态：运行时间、上游证书强制校验状态、失败透传开关、严格网络初始化开关、Body 大小限制、控制台账号和 Web 监听地址。
- **HTTPS 解密证书**：显示当前证书模式。`rootca` 模式显示 CA 名称、SHA-256 指纹、生效/到期时间，并提供“下载 iPhone 描述文件”和“下载 Root CA 证书”；`malformed` 模式显示畸形叶证书链提示。
- **最近请求**：显示最近 12 条 Flow 的平铺列表，可点击行打开详情，也可点击“查看全部”进入“网络请求”页。

### 网络请求

“网络请求”页用于查看经过透明网关的全部 Flow。

- 筛选条件：全文搜索、主机包含、客户端 IP、HTTP 方法和状态码范围（`2xx`、`3xx`、`4xx`、`5xx`）。
- 操作：筛选、重置、清空记录；列表支持上一页/下一页分页。
- 表格列：时间、设备、方法、主机/路径、状态码、耗时、规则命中、标记。
- 标记会显示“伪造”“透传”“错误”“规则 N”等状态。
- 页面通过 WebSocket 接收实时 Flow 事件；点击任意请求行打开右侧详情抽屉。

请求详情抽屉包含四个页签：

| 页签 | 内容 |
| --- | --- |
| 概览 | Flow ID、时间、客户端 IP/端口、请求 URL、协议、状态码、耗时、拦截/透传结果、Host/SNI、证书推断域名、上游证书 CN/SAN、错误 |
| 请求 | 请求头和请求体；可显示解码后的 Body，并支持复制 |
| 响应 | 响应头和响应体；可显示解码后的 Body，并支持复制 |
| TLS 与规则 | TLS 版本、密码套件、ALPN、上游证书数量、CN/SAN、上游校验状态，以及每个命中规则的阶段、动作、耗时、错误和 `ctx.log` 输出 |

### 请求列表域名分组

“网络请求”页的请求列表支持按域名合并收纳，适合把同一站点的多条请求折叠查看。

- 开启顶栏“推断域名”且请求的 `host` 是裸 IP 时，优先使用上游证书 CN/SAN 推断出的域名作为分组域名；关闭“推断域名”或无法推断时，使用真实 Host。
- 没有域名 SNI 的裸 IP 请求仍保留真实 IP；Flow 详情中的 Host/SNI、上游证书 CN/SAN 不会丢失。
- 同一域名（大小写不敏感）的请求合并为一个可展开/收起的分组行；分组只聚合**当前筛选结果当前页**的请求，默认全部收起。
- 分组头显示展开/收起箭头、域名、当前页该域名请求数、“证书推断”标记、错误/规则命中/透传数量徽章、最近请求时间，以及单个客户端 IP 或设备数量。
- 展开后，子请求行主要显示路径；如果该请求的域名来自证书推断，仍会附带原始 Host/IP 提示。点击子请求行仍可打开 Flow 详情抽屉。
- 点击分组头可用鼠标展开/收起，也支持键盘 `Enter` 和 `Space`。
- 列表右上角提供“全部展开”“全部收起”和“域名分组”开关。关闭“域名分组”后恢复平铺请求列表，“全部展开/全部收起”按钮禁用。
- “域名分组”开关状态保存在浏览器 `localStorage`，key 为 `scriptmitm.flowGrouping`（`1` 开启、`0` 关闭）。
- 分组只作用于“网络请求”完整列表；概览页“最近请求”保持原来的平铺显示。筛选、分页、清空记录、实时刷新和详情抽屉不受影响。

### 客户端设备

“设备”页根据源 IP 聚合当前内存中的 Flow（默认最多保留 `FLOW_LIMIT=5000` 条），展示：

- 客户端 IP；
- 请求数、错误数；
- 拦截 / 透传数量；
- 最近访问时间；
- 访问过的主机列表；
- User-Agent 列表。

### JS 规则工作区

“JS 规则”页用于管理所有 JavaScript 规则：

- 左侧导航的“JS 规则”可以展开 `rules/` 文件夹，文件夹下显示已保存的规则文件；文件名自动补充 `.js`，并显示启用/停用状态。
- 点击规则文件进入工作区。顶部显示规则名称、启用状态、优先级、超时和匹配条件摘要，并提供启用/停用开关、“保存代码”“编辑规则”“删除”按钮。
- 工作区右侧分为左右两栏：左侧是脚本代码编辑器，右侧是该规则的运行日志。
- 代码编辑器基于 CodeMirror，支持 JavaScript 语法高亮、行号、括号匹配、自动闭合括号、上下文自动补全；输入时可触发补全，也可用 `Ctrl+Space` 手动触发。
- 运行日志显示该规则命中的 Flow、请求阶段/响应阶段、动作、耗时、客户端 IP、状态码、错误和 `ctx.log` 输出；支持刷新，点击日志条目可打开对应 Flow 详情。
- “保存代码”只保存当前规则脚本；“编辑规则”打开现有规则表单，可修改名称、优先级、超时、匹配条件和脚本代码。
- “新建规则”弹窗提供规则元数据、匹配条件、脚本模板、脚本编辑器和测试面板。测试规则不会发送真实网络请求，可分别测试 `onRequest` 和 `onResponse` 阶段。

### 推断域名与主题

- **推断域名**：默认开启，服务端保存到 `data/settings.json`。开启时，裸 IP 请求在列表中优先显示上游证书 CN/SAN 推断出的域名；关闭后显示真实 Host/IP，但证书 CN/SAN 仍保留在 Flow 详情中。该开关只影响控制台展示，不改变透明代理的上游连接或实际拦截行为。
- **主题**：支持 `自动`、`白天`、`夜间`。选择结果保存在浏览器 `localStorage` 的 `scriptmitm.theme`；`自动` 会跟随系统 `prefers-color-scheme`，系统主题变化时同步更新。

## JavaScript 规则

控制台“JS 规则”中可以新建、启停、编辑、删除和测试规则。左侧文件夹显示规则文件，点击文件后右侧分栏编辑脚本并查看运行日志。规则按优先级排序执行；规则匹配字段：

| 字段 | 说明 |
| --- | --- |
| `host` | 精确域名，或 `*.example.com` 通配子域名 |
| `hostRegex` | Go 正则匹配域名 |
| `methods` | HTTP 方法数组，例如 `["POST"]` |
| `pathRegex` | Go 正则匹配路径 |
| `clientCidrs` | 客户端 IP 或 CIDR 数组 |

脚本可以定义 `onRequest(ctx)` 和/或 `onResponse(ctx)`。

### 请求改写

```js
function onRequest(ctx) {
  if (ctx.request.method !== "POST") {
    return { action: "continue" };
  }

  const body = ctx.request.json();
  body.injected = true;
  ctx.request.setJson(body);
  ctx.request.headers["X-ScriptMitm"] = "request-rewritten";

  ctx.log("request rewritten", ctx.request.host, ctx.request.path);
  return { action: "continue" };
}
```

### 响应改写

```js
function onResponse(ctx) {
  const contentType = ctx.response.headers["Content-Type"] || "";
  if (!String(contentType).includes("application/json")) {
    return { action: "continue" };
  }

  const data = ctx.response.json();
  data.injectedBy = "ScriptMitm";
  ctx.response.setJson(data);
  ctx.response.headers["X-ScriptMitm"] = "response-rewritten";
  return { action: "continue" };
}
```

### 直接返回伪造响应

在请求阶段直接返回响应对象，后续规则和上游请求都会停止：

```js
function onRequest(ctx) {
  if (ctx.request.host === "api.example.com") {
    return {
      status: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mocked: true })
    };
  }
}
```

也可以调用 `ctx.respond({ status: 403, body: "blocked" })`。

### 示例：按 query 参数修改 JSON 响应

例如针对下面的请求：

```text
GET https://license.autotouch.net/license?v=4&id=QRY5619TPF
```

可以创建一条规则，匹配条件设为：

| 字段 | 值 |
| --- | --- |
| `host` | `license.autotouch.net` |
| `methods` | `["GET"]` |
| `pathRegex` | `^/license$` |

然后在 `onResponse` 中检查 `id` 参数并改写响应：

```js
function onResponse(ctx) {
  const query = "&" + String(ctx.request.query || "") + "&";
  if (query.indexOf("&id=QRY5619TPF&") === -1) {
    return { action: "continue" };
  }

  ctx.response.setJson({
    validated: true,
    key: "QRY5619TPF",
    create_time: "2026-12-26 00:00:00",
    scriptmitm: true
  });
  ctx.response.headers["Content-Type"] = "application/json; charset=utf-8";
  ctx.log("autotouch license response rewritten");
  return { action: "continue" };
}
```

这个示例只会在响应阶段修改匹配请求的 JSON，不会直接伪造上游请求；如果只需要本地测试而不访问上游，可以在 `onRequest` 中直接返回响应对象。示例仅用于你有权测试的接口。

### 示例：京东 Loon 规则复刻模板

控制台“新建规则”的“脚本模板”选择“京东去广告（Loon 复刻）”即可载入 `web/dist/templates/jd-loon.js`。该模板把提供的 Loon `[Rule]`、`[Rewrite]`、`[Script]` 合并为一条 ScriptMitm 规则，建议填写以下匹配条件：

| 字段 | 值 |
| --- | --- |
| `hostRegex` | `^(api\.m\.jd\.com|[A-Za-z0-9_]{32}\.jddebug\.com)$` |
| `pathRegex` | `^/(client\.action|diagnose)$` |
| `timeoutMs` | `1000`（建议） |

模板行为与原始 Loon 配置的对应关系：

- `http://<32位字符>.jddebug.com/diagnose?...`：请求阶段直接返回 `403`，阻止诊断请求；HTTPS 请求不会被这条规则拒绝。
- `searchBoxWord`、`stationPullService`、`uniformRecommend0`、`uniformRecommend6`：请求阶段直接返回 `200 {}`，对应原配置的 Map Local。
- `basicConfig`：响应阶段仅当字段已经存在时，将 `data.JDMessage.socketmonitor.isSocketEstablishedAhead`、`data.JDMessage.socketmonitor.isSocketReport`、`data.JDHttpToolKit.httpdns.httpdns` 改为 `0`，不会新增缺失字段。
- `deliverLayer`、`getTabHomeInfo`、`myOrderInfo`、`orderTrackBusiness`、`personinfoBusiness`、`start`、`welcomeHome`：响应阶段执行从 `JD_remove_ads.js` 迁移的京东广告清理逻辑。

ScriptMitm 的主机正则只匹配域名、路径正则只匹配路径，不包含协议和 query，因此模板在脚本内部再次检查协议、域名和 `functionId`。脚本保持 ES5 写法，以兼容 Goja 执行环境。

### 脚本 API

- `ctx.request`：`method`、`url`、`scheme`、`host`、`port`、`path`、`query`、`clientIp`、`headers`、`bodyTruncated`、`bodySize`
- `ctx.response`：`status`、`headers`、`bodyTruncated`、`bodySize`
- Body 方法：`bodyText()`、`bodyBase64()`、`json()`、`setBody()`、`setBodyBase64()`、`setJson()`
- `ctx.flow`：当前 Flow 的 `id`、`clientIp`、`scheme`、`protocol`、`host`、`port`、`method`
- `ctx.log(...)`：写入 Flow 规则命中日志
- `ctx.stop()`：当前规则执行后停止后续规则
- `ctx.respond(object)`：直接生成响应
- 返回 `{ action: "continue" }` 继续；请求阶段返回带 `status` 的对象或 `{ action: "respond", ... }` 可直接响应；返回 `{ action: "stop" }` 停止后续规则

Body 超过 `MAX_BODY_BYTES` 时会截断，并设置 `bodyTruncated`。脚本默认超时 300ms，最大 5000ms，可在环境变量中调整；复杂脚本请先使用控制台的规则测试功能。

## 配置项

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `IMAGE` | `scriptmitm:local` | Compose 使用的镜像 |
| `HOST_DATA_DIR` | `./data` | 宿主机数据目录，容器内固定为 `/data` |
| `DATA_DIR` | `/data` | 容器内数据目录 |
| `HTTP_LISTEN` | `0.0.0.0:15080` | 透明 HTTP 监听地址 |
| `HTTPS_LISTEN` | `0.0.0.0:15443` | 透明 HTTPS 监听地址 |
| `WEB_LISTEN` | `0.0.0.0:8080` | Web 控制台监听地址 |
| `LAN_IFACE` | `eth0` | 容器内网卡，macvlan 场景不要改成 `eno1` |
| `LAN_SUBNET` | `192.168.0.0/24` | 局域网网段 |
| `LAN_GATEWAY` | `192.168.0.1` | 路由器地址 |
| `CONTAINER_IP` | `192.168.0.200` | 容器 macvlan 地址 |
| `INTERCEPT_CLIENTS` | `192.168.0.0/24` | 允许拦截的客户端网段 |
| `ADMIN_USER` | `admin` | 控制台账号 |
| `ADMIN_PASSWORD` | 自动生成 | 控制台密码；留空时读取 `data/admin-password` |
| `SESSION_SECRET` | 自动生成 | 会话签名密钥 |
| `COOKIE_SECURE` | `false` | 控制台启用 HTTPS 反向代理后设为 `true` |
| `ENABLE_NFTABLES` | `true` | 兼容旧配置；为 `true` 时启用透明网关数据面，实际后端由 `DATAPLANE` 决定 |
| `DATAPLANE` | `auto` | 数据面后端：`auto`、`nftables` 或 `iptables`；CentOS 7 使用 `iptables` |
| `CERT_MODE` | `rootca` | HTTPS 证书模式：`rootca` 使用持久化 Root CA 动态签发普通叶证书，`malformed` 使用旧畸形叶证书链 |
| `STRICT_NETWORK_SETUP` | `false` | 网络初始化失败时是否拒绝启动 |
| `PASSTHROUGH_ON_FAILURE` | `true` | 上游证书获取或 MITM 失败时透传 |
| `PASSTHROUGH_TTL` | `30m` | MITM 失败后透传缓存的有效期 |
| `MITM_BYPASS_DOMAINS` | 内置 Apple 系统服务列表 | 始终透传的域名，逗号分隔；留空使用内置 Apple 列表，`none` 禁用，`*` 全部透传 |
| `SENSITIVE_HEADERS` | `authorization,cookie,set-cookie,proxy-authorization` | 需要脱敏的请求/响应头名称，逗号分隔 |
| `REDACT_SENSITIVE_HEADERS` | `true` | 是否在服务端保存/展示前脱敏敏感头 |
| `MAX_BODY_BYTES` | `2097152` | 单次捕获 Body 上限（字节） |
| `MAX_DECOMPRESSED_BYTES` | `8388608` | 解压后 Body 上限（字节） |
| `FLOW_LIMIT` | `5000` | 内存中保留的 Flow 数量 |
| `RULE_TIMEOUT_DEFAULT_MS` | `300` | JS 规则默认超时 |
| `RULE_TIMEOUT_MAX_MS` | `5000` | JS 规则最大超时 |
| `LOG_LEVEL` | `info` | 服务日志级别 |

## 敏感请求头显示与脱敏

默认配置 `REDACT_SENSITIVE_HEADERS=true`。代理在把 Flow 保存到内存和广播到控制台之前，会将 `SENSITIVE_HEADERS` 中的头替换为 `[REDACTED]`。默认列表是：

```text
authorization
cookie
set-cookie
proxy-authorization
```

因此默认情况下，控制台的请求头/响应头字段不会拿到这些原始值。需要注意的是，规则脚本执行阶段仍可能访问到原始请求头；如果脚本中调用 `ctx.log(ctx.request.headers.Cookie)`，敏感值可能进入规则日志。除非确实需要调试，否则不要记录敏感头。

如果需要在受控内网中查看原始 Cookie、Authorization 等值，在 `.env` 中设置：

```dotenv
REDACT_SENSITIVE_HEADERS=false
```

需要调整脱敏字段列表时，可以同时设置：

```dotenv
SENSITIVE_HEADERS=authorization,cookie,set-cookie,proxy-authorization
```

修改 `.env` 后必须重新创建容器：

```bash
docker compose up -d --no-build --force-recreate
```

> 安全警告：关闭脱敏后，原始 Cookie、Authorization、Set-Cookie 等凭据会出现在控制台、Flow 数据和规则日志中。只应在明确授权的受控局域网中临时使用，调试完成后恢复 `REDACT_SENSITIVE_HEADERS=true`，并限制 8080 端口的访问范围。

## 已知限制与排查

- **证书固定（Certificate Pinning）App**：无法通过 MITM 解密；默认会回退为 TCP 透传，Flow 中会标记 passthrough。
- **App 提示 TLS / 安全连接失败**：确认 `.env` 使用 `CERT_MODE=rootca`，并在每台客户端安装、完全信任控制台提供的 Root CA。`CERT_MODE=malformed` 会继续使用畸形叶证书链，严格 TLS 客户端可能拒绝；可用 `MITM_BYPASS_DOMAINS` 排除特定域名，设为 `*` 可完全关闭 MITM。
- **安装 Root CA 后仍有个别 App 失败**：可能是 Certificate Pinning、QUIC/HTTP3、ECH、证书透明度策略或 App 自带的网络栈校验；这些流量无法保证解密，失败后默认按配置透传。
- **QUIC / HTTP/3**：容器丢弃客户端 UDP 80/443，强制浏览器和 App 回退 TCP。若客户端强制 QUIC，则表现为连接失败。
- **仅拦截 TCP 80/443**：其他端口按网关转发和 NAT 处理，不做 HTTP 解析。
- **IPv6 绕过风险**：容器只丢弃实际进入 `eth0` 的 IPv6 流量。如果 iPhone 仍通过路由器 RA 获得 IPv6 默认路由，IPv6 请求会绕过 `192.168.0.200`。真机测试前应关闭 iPhone/路由器的 IPv6，或另外部署 IPv6 透明网关。
- **nftables NAT 报错 `chain prerouting_nat ... No such file or directory`**：Docker 容器通常没有 `CAP_SYS_MODULE`，宿主机需要先加载 nftables NAT 内核模块：
  ```bash
  sudo modprobe nf_tables nf_nat nft_chain_nat nft_nat nf_conntrack
  docker restart scriptmitm
  ```
  如果模块不存在，请在 Debian/Ubuntu 宿主机安装对应内核的 `linux-modules-extra-$(uname -r)` 后重试。CentOS 7 内核 3.10 不支持现代 nftables NAT，不要修 nftables，直接在 `.env` 设置 `DATAPLANE=iptables`。
- **iptables 后端初始化失败**：确认 CentOS 7 宿主机内核模块已加载：
  ```bash
  sudo modprobe ip_tables iptable_filter iptable_nat iptable_raw nf_conntrack nf_conntrack_ipv4 nf_nat xt_REDIRECT
  docker restart scriptmitm
  ```
  容器内只使用 `iptables-legacy` / `ip6tables-legacy`，不会误用 `iptables-nft`。
- **`/proc/sys/...: read-only file system` 警告**：Docker 会以只读方式挂载 `/proc/sys`。Compose 已通过 `sysctls` 设置所需值；新镜像会先读取当前值，值正确时不再尝试写入。可用以下命令确认：
  ```bash
  docker exec scriptmitm cat /proc/sys/net/ipv4/ip_forward
  ```
- **iPhone 无法上网**：确认 `eno1` 存在且为有线网卡、路由器未开启客户端隔离、`192.168.0.200` 未与其他设备冲突、容器日志无 dataplane 警告。
- **宿主机打不开控制台**：macvlan 子接口默认不能直接和父网卡通信，使用 `sudo ENABLE_HOST_SHIM=1 ./scripts/setup-macvlan.sh`，并确保 `192.168.0.201` 未被占用。
- **重启后 macvlan 设置丢失**：重新执行 `sudo ./scripts/setup-macvlan.sh`；Docker 网络本身通常会持久化。
- **控制台只支持明文 HTTP**：不要在公网开放 8080；跨网访问请放在受控 VPN 或 HTTPS 反向代理后。
- **数据安全**：`data/rootca-key.pem` 是 Root CA 私钥，`data/attacker-key.pem` 是畸形叶证书私钥，`data/admin-password` 是管理员密码，`data/session-secret` 是会话密钥，均应限制访问权限并备份到可信位置；不要把它们提交到 Git 或发送到聊天中。

## 开发检查

```bash
gofmt -w cmd internal web
go test ./...
go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/scriptmitmd-linux-amd64 ./cmd/scriptmitmd
```


