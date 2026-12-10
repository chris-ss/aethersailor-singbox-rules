# Aethersailor sing-box SRS 自动同步规则集

本项目每天跟踪 Aethersailor 分流规则，使用 sing-box 1.14.8 编译为可长期订阅的 SRS。

**按需订阅**

- 通用分流（含办公网络）：订阅 4 份 `custom-direct-*` 和 `custom-proxy-*`，直连和代理各有域名、Classical 两份。
- Steam 下载直连：在上述 4 份基础上，再订阅 `steam-cdn-domain.srs` 和 `steam-cdn-classical.srs`。

只有希望剩余非 80/443 流量直连时，才添加 `custom-port-direct.srs`，并放在已有业务分流规则之后。

**如何判断是否最新**　Actions 计划每天北京时间 05:26 检查上游；只有 SRS 内容变化才更新 `rules` 分支；客户端按自身 `update_interval` 拉取。清单日期记录产物生成时间，即使日期没变，每日检查也可能已正常完成。[Actions 记录](https://github.com/chris-ss/aethersailor-singbox-rules/actions/workflows/update-rules.yml) · [发布清单](https://github.com/chris-ss/aethersailor-singbox-rules/blob/rules/manifest.json)

---

## 1. 公开订阅地址（可直接复制）

所有产物均无需登录或令牌，固定从 `rules` 分支提供，仅在 8 份规则全部转换、编译、反编译校验与运行期语义测试全部通过后，才会通过同一次 Git 提交原子发布；规则内容无变化时不重复提交。

| 上游文件（`rule/`） | 发布文件 | 用途 | 公开下载地址 |
| --- | --- | --- | --- |
| `Custom_Direct_Domain.yaml` | `custom-direct-domain.srs` | 自定义直连域名 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-direct-domain.srs` |
| `Custom_Direct_Classical_IP.yaml` | `custom-direct-classical.srs` | 自定义直连 IP、源端口和目标端口 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-direct-classical.srs` |
| `Custom_Proxy_Domain.yaml` | `custom-proxy-domain.srs` | 自定义代理域名 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-proxy-domain.srs` |
| `Custom_Proxy_Classical_IP.yaml` | `custom-proxy-classical.srs` | 自定义代理 Classical 规则 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-proxy-classical.srs` |
| `Custom_Port_Direct.yaml` | `custom-port-direct.srs` | 非 80/443 目标端口规则 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-port-direct.srs` |
| `Steam_CDN_Domain.yaml` | `steam-cdn-domain.srs` | Steam CDN 域名 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/steam-cdn-domain.srs` |
| `Steam_CDN_Classical_IP.yaml` | `steam-cdn-classical.srs` | Steam CDN IP 等 Classical 规则 | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/steam-cdn-classical.srs` |
| `Tailscale_STUN.list` | `tailscale-stun-ip.srs` | 可选：Tailscale STUN 目标 IP | `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/tailscale-stun-ip.srs` |

每次发布的元数据清单（上游 Commit SHA、编译器版本、8 份文件输入条目数及产物 SHA-256）：

- `https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/manifest.json`

---

## 2. Momo / sing-box 1.14.8 接入示例

> [!IMPORTANT]
> **出口与规则优先级由客户端（Momo 模板）决定**：`.srs` 只描述匹配条件，不包含出口动作。
> 请务必注意规则顺序——`custom-port-direct.srs` 覆盖 `1-79`、`81-442`、`444-65535` 几乎所有非 80/443 目标端口。**如果将 `custom-port-direct` 放在代理域名规则（如 `custom-proxy-domain` 或你的代理规则组）之前，访问代理域名的 `8443` 等非标端口时会被提前匹配走直连！**

合并到 Momo 模板时保留现有规则顺序。把可选的 custom-port-direct 放在所有需要优先代理的规则之后、最终兜底之前。按实际出站标签替换 direct 和 proxy，仅保留已订阅的规则引用。下载出口由 HTTP 客户端的 detour 指定。

```json
{
  "http_clients": [{"tag": "rules-download", "detour": "proxy"}],
  "route": {
    "rule_set": [
      {
        "tag": "custom-direct-domain",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-direct-domain.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "custom-direct-classical",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-direct-classical.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "custom-proxy-domain",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-proxy-domain.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "custom-proxy-classical",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-proxy-classical.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "custom-port-direct",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/custom-port-direct.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "steam-cdn-domain",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/steam-cdn-domain.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      },
      {
        "tag": "steam-cdn-classical",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/steam-cdn-classical.srs",
        "http_client": "rules-download",
        "update_interval": "1d"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "rule_set": [
          "custom-direct-domain",
          "steam-cdn-domain"
        ],
        "action": "route",
        "outbound": "direct"
      },
      {
        "rule_set": [
          "custom-proxy-domain"
        ],
        "action": "route",
        "outbound": "proxy"
      },
      {
        "rule_set": [
          "custom-direct-classical",
          "steam-cdn-classical"
        ],
        "action": "route",
        "outbound": "direct"
      },
      {
        "rule_set": [
          "custom-proxy-classical"
        ],
        "action": "route",
        "outbound": "proxy"
      },
      {
        "rule_set": [
          "custom-port-direct"
        ],
        "action": "route",
        "outbound": "direct"
      }
    ],
    "final": "proxy"
  }
}
```

### 可选：Tailscale STUN 直连

地址来自 Tailscale 官方默认 DERP Map，仅含 IPv4 /32、IPv6 /128，不含自建 DERP。需要 STUN 直连时，在 `route.rule_set` 追加以下对象：

```json
{
  "tag": "tailscale-stun-ip",
  "type": "remote",
  "format": "binary",
  "url": "https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules/tailscale-stun-ip.srs",
  "http_client": "rules-download",
  "update_interval": "1d"
}
```

在通用分流规则之前添加以下 `route.rules` 条目。SRS 只包含目标 IP，客户端同时限定 UDP 和目标端口 3478。

```json
{
  "rule_set": "tailscale-stun-ip",
  "network": "udp",
  "port": 3478,
  "action": "route",
  "outbound": "direct"
}
```

### 关于 `no-resolve` 与避免额外 DNS 解析的说明

上游 Clash/Mihomo 规则中的 `IP-CIDR,...,no-resolve` 是 Clash 客户端层面的控制标志，**sing-box 的 `.srs` 二进制规则集格式本身不携带 `no-resolve` 语义，也无法仅靠 `.srs` 复刻 Clash 的 DNS 解析策略**。

在 sing-box 1.14.8 中，避免为匹配 IP 规则而对域名连接触发额外 DNS 解析的做法是：

1. **不在 `route.rules` 中随意对所有流量前置 `action: "resolve"`**：在 sing-box 1.12+ / 1.14.8 中，路由阶段的 `ip_cidr` 规则默认仅在连接本身带有目标 IP（例如透明代理直连 IP、FakeIP 还原外已解析 IP，或之前显式执行过 `action: "resolve"`）时匹配，**不会自动隐式为域名发起 DNS 解析**。
2. **域名规则排在 IP/Classical 规则之前**：先由 `custom-direct-domain`、`custom-proxy-domain`、`steam-cdn-domain` 等域名规则命中并结束路由，减少落入后续 IP 规则的域名连接。
3. **如确需对部分未命中域名规则的流量按 GeoIP / IP 规则分流**：仅在全部域名规则之后、且在 IP 规则之前按需添加 `action: "resolve"`；若你希望 `custom-direct-classical` / `steam-cdn-classical` / `custom-proxy-classical` 保持类似 Clash `no-resolve` 的“仅匹配纯 IP 连接、不主动解析域名”行为，**请将它们放在 `action: "resolve"` 之前**。

---

## 3. 转换语义与安全保障

| 项目 | 保障机制 |
| --- | --- |
| 域名精确与后缀语义 | 普通域名 `example.com` 转为 `domain`（精确匹配）；`+.example.com` 转为 `domain_suffix: ["example.com"]`（覆盖根域名和任意子域名，绝不误匹配 `badexample.com`）；`.example.com` 转为 `domain_suffix: [".example.com"]`（仅匹配子域名）。 |
| Classical 逐行解析 | `Custom_Direct_Classical_IP.yaml` 等文件按实际类型解析，完整支持 `IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`SRC-IP-CIDR6`、`DST-PORT`（单端口及范围 `start-end` -> `start:end`）、`SRC-PORT`（单端口及范围）、`DOMAIN*`。 |
| 独立命中（纯 OR 语义） | sing-box 单个 headless rule 对象内混放 `ip_cidr`、`port`、`source_port` 会触发隐式 `AND`。转换器按匹配维度拆分为多个独立 rule 对象放入 `rules[]`，确保同文件内任意一条上游规则独立命中、绝不误写成 `AND`。 |
| 未知语法显式失败 | 遇到不支持的规则类型、非法 CIDR/域名/端口、未知修饰符、文件缺失或空 `payload`，转换器立即抛出带**来源文件名、条目索引与原始内容**的错误并中止构建，已发布的 `rules` 分支保持上一版完整产物不变。 |
| 原子更新与变更检测 | 每次运行先固定解析上游 `main` 分支单个 Commit SHA，再拉取全部 8 份源文件；全部转换、使用固定 **sing-box 1.14.8**（校验官方 tarball SHA-256）编译、反编译等价性校验、运行期真实 sing-box 路由匹配测试通过后，仅在 8 份 `.srs` SHA-256 有变化时以单次提交原子推送至 `rules` 分支。 |

---

## 4. 自动化更新与手动触发

- **定时更新**：`.github/workflows/update-rules.yml` 每天 UTC `21:26`（北京时间 `05:26`）自动运行一次。
- **手动触发**：在 GitHub 仓库 **Actions -> Update and Publish SRS Rules -> Run workflow** 可随时手动执行：
  - `dry_run`：勾选后仅构建和校验，不推送到 `rules` 分支。
  - `simulate_unknown_rule`：故障演练参数，可注入一条测试规则（如 `UNSUPPORTED-TYPE,example.com`），验证工作流是否显式报错且不改动 `rules` 分支已发布文件。**只要该参数非空，工作流均强制禁止发布到 `rules` 分支**（即使误填合法规则也只会跳过发布，绝不污染线上产物）。

---

## 5. 本地开发与验收测试

```bash
pip install -r requirements.txt

# 运行单元测试 + sing-box 1.14.8 端到端语义测试（需在 PATH 中或通过 SING_BOX_BIN 指定 sing-box 1.14.8）
pytest -v

# 手动构建全部 8 份规则到 build/dist/
python -m scripts.builder --sing-box sing-box --out-dir build

# 从公开 raw 地址重新下载全部 8 份产物并用 sing-box 1.14.8 验证
python -m scripts.verify_srs \
  --sing-box sing-box \
  --base-url https://raw.githubusercontent.com/chris-ss/aethersailor-singbox-rules/rules
```

---

## 许可说明

- 本仓库的转换脚本、测试与 GitHub Actions 工作流采用 MIT License。
- 上游规则数据版权归 [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) 原作者及对应上游来源所有，沿用上游许可协议（CC BY-SA 4.0）。
