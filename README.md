# xc-v2node

基于修改版 `xray-core` 的 V2board / Xboard / Gvboard / XCBoard 增强节点服务端，内置**节点机一次性接入、出站域名/IP 审计、NodeGuard 节点入口无效 UUID 探测、SSH 爆破监控、TCP 诱饵端口蜜罐与独立蜜罐机模式**。

**注意：完整风控、内鬼猎手与节点机编排功能需搭配对应的面板后端使用。**

## 软件安装

### 一键安装（Gvboard / XCBoard 增强版）

```bash
wget -N https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/install.sh && bash install.sh
```

增强版从 `gvboard` 分支发布，版本号带 `-gvboard` 后缀（如 `v0.4.9-gvboard.5-xc2`），以预发布版本发布在 GitHub Releases。`v2node update` 会自动安装最新 `-gvboard` 版本；指定版本时请写完整版本号。

### 节点机模式一键接入

在面板系统配置中开启“节点机一次性接入”后，在面板「服务器 → 节点机」或「内鬼查看 → 内鬼猎手 → 蜜罐机器管理」中添加节点机，复制面板生成的命令在服务器上以 `root` 执行即可：

```bash
wget -N https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/install.sh && bash install.sh --panel https://panel.example.com --code 面板生成的接入码
```

- 接入码 30 分钟内有效、仅可使用一次；接入后凭据保存在 `/etc/v2node/machines/`（每个面板一份，仅 `root` 可读），无需手动配置通讯密钥或 `config.json`。
- 已安装的 `v2node` 可直接执行 `v2node enroll --panel 面板地址 --code 接入码` 后重启服务。
- **支持一机多面板**：对其他面板执行其生成的命令即可保留原有面板；`v2node unenroll` 可查看或移除指定面板。
- `/etc/v2node/config.json` 若存在可与节点机模式同时运行；修改后自动热加载。
- 远程更新：面板下发版本号后，`v2node` 自动从 `xcxcaoe/xc-v2node` 的 GitHub Releases 下载对应架构安装包，并按 `.dgst` 文件校验 SHA-256，确认可执行后原地替换重启；失败时保留原程序并上报错误原因。

---

## 新增安全与风控功能说明

### 1. NodeGuard 节点入口无效 UUID 探测（防误杀）

当节点入站流量出现**无效 UUID / 未知凭证探测**（例如内鬼扫描节点、未授权客户端撞库探测）时：

- `xc-v2node` 实时捕获入站认证失败来源的真实客户端公网 IP 与探测协议/端口，批量上报至面板 `/api/v2/server/machine/nodeguard`。
- **7 天正常订阅豁免机制**：面板在判定时会自动核对近期（7 天内）有正常订阅/认证记录的用户 IP，避免正常用户因过期配置或客户端缓存重连被误杀；未豁免的探测 IP 会进入「内鬼猎手 → NodeGuard 节点探测」候选审核队列。

### 2. SSH 爆破实时监控

- 开启 `ssh_watch` 后，`xc-v2node` 自动追踪本机 `/var/log/auth.log`、`/var/log/secure` 或 `systemd-journald` 中的 SSH 登录失败与非法用户爆破日志（`Failed password` / `Invalid user` / `Connection closed by authenticating user`）。
- 解析出真实攻击源公网 IP、目标用户名与尝试次数后，批量上报至面板 `/api/v2/server/machine/honeypot`（`kind: ssh_bruteforce`），并同步写入「蜜罐探针线索」及关联风险分析。

### 3. TCP 诱饵端口蜜罐（严格忽略 UDP）

- 开启后按面板下发的 `tcp_ports`（如 `[2222, 2323, 3389, 6379, 8080]`）监听未占用的 TCP 端口作为诱饵。
- 任何外部主机与诱饵端口建立 TCP 连接时，立即记录真实对端公网 IP 与端口并断开，上报 `kind: tcp_scan`。
- **严格忽略 UDP 流量**：故意不监听 UDP 诱饵端口，防止 QUIC / Hysteria2 / HTTP3 正常业务重传或端口探测造成误报误杀。

### 4. 独立蜜罐机模式

- 在面板「内鬼查看 → 内鬼猎手 → 蜜罐机器管理」中，可将任意一台服务器标记为**独立蜜罐机**（不承载代理节点流量，仅运行 SSH 爆破监控与 TCP 诱饵端口探针）。
- 面板本机已内置 SSH 守护监控，无需额外安装；其他外部独立服务器直接点击面板右侧生成的一键安装命令部署即可。

### 5. 出站域名 / IP 审计

搭配支持审计接口的面板时，随节点信息自动拉取 `/api/v1/server/UniProxy/audit` 审计规则并随流量上报命中记录：

- 支持**记录**（放行并上报）、**阻断**（断开并上报）、**封禁用户**（节点本地 10 分钟拒绝连接 + 面板联动封禁账号）。
- 节点不做额外 DNS 解析：域名规则仅匹配客户端请求或嗅探到的域名，IP 规则仅匹配直连 IP。

---

## 注意事项（必读）

1. **避免端口冲突**：`tcp_ports` 诱饵端口列表**切勿**填写当前服务器已被 SSH（默认 `22`）、面板 Web（`80`/`443`）或任何代理节点占用的端口，否则诱饵监听会跳过或失败。
2. **务必配置白名单 (`exclude_ips`)**：请在面板配置中将**面板服务器公网 IP**、**管理员常用办公/家用公网 IP** 以及受信任跳板机 IP 加入 `exclude_ips` 白名单，防止管理或健康检查连接触发蜜罐告警。
3. **禁止出现 `127.0.0.1` 回环地址（反代透传要求）**：
   - 若面板前端经过 Nginx、Cloudflare 或其他反代，务必配置 `X-Real-IP` / `X-Forwarded-For` 请求头透传，并在面板后端 `TrustProxies` 中放行对应反代 IP，确保节点机心跳、订阅风控与蜜罐上报记录到的是**真实客户端公网 IP**，而非 `127.0.0.1` 回环地址。
   - 节点机直连面板时请使用公网域名/IP，不要通过本机回环隧道转发后未带真实源 IP 头。
4. **防火墙放行**：若需让外部扫描流量命中 TCP 诱饵端口，请确保云厂商安全组与系统防火墙（`ufw`/`firewalld`/`iptables`）已放行对应的诱饵端口；同时保留 SSH 管理端口的正常访问控制。
5. **版本校验**：远程更新默认从 `https://github.com/xcxcaoe/xc-v2node/releases/download/` 拉取安装包并校验 `.dgst` SHA-256 摘要，请确保节点机可正常访问 GitHub Releases。

---

## 构建

```bash
GOEXPERIMENT=jsonv2 go build -v -o build_assets/v2node -trimpath -ldflags "-X 'github.com/wyx2685/v2node/cmd.version=$version' -s -w -buildid="
```
