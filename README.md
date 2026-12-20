# X-Vault — 安全、私密的 Xray-core 现代极简管理面板

> 保留经典单机 X-UI 的直观顺手布局，同时将 **安全隐蔽、隐私零日志、多设备管理、免折腾证书** 做成默认内置能力。

## 核心亮点

- **默认极低暴露面（SSH 隧道隐身模式）**：
  - 安装默认仅监听 `127.0.0.1` + 随机高端口 + 随机隐藏根路径（`/p/<随机串>/`），访问根域名直接返回 `404`，公网扫描器无法识别面板特征。
  - 若需要公网浏览器直连，可在面板内一键切换 **自动 ACME（Let's Encrypt）HTTPS 证书**，填好域名即可全自动申请与续期，无需手动折腾 `acme.sh` 或暴露 Cloudflare Global API Key。
- **内置强安全与高隐私**：
  - 首次初始化强制生成 16 位高强度随机密码（彻底告别 `admin/admin`），bcrypt 哈希存储。
  - 原生支持 **TOTP 2FA 双因素认证** + **登录失败 5 次自动锁定 15 分钟** + 严格安全响应头。
  - 默认开启 **隐私零访问日志**（`access: "none"`），自动拦截私网探测流量（`geoip:private -> block`）。
  - **纯本地嵌入式前端**（零第三方 CDN 外链、纯本地 JS 生成二维码），绝不向外部网站泄露节点链接或 2FA 密钥。
- **多协议 + 多设备友好**：
  - 主力支持 **VLESS-REALITY (Vision)**（免域名、免证书、借用正规大站 TLS 握手特征，抗主动探测能力极强），一键自动生成 X25519 公私钥与 ShortID。
  - 完整支持 **VMess / Trojan / Shadowsocks 2022 / SOCKS5 / HTTP** 与 TCP / WS / gRPC / XHTTP 传输层。
  - 支持同一入站下按设备拆分多个客户端，一键扫码导入与加密通用订阅链接（支持随时轮换令牌）。
- **零 CGo 静态单二进制 + 透明构建**：
  - 纯 Go 编写（`CGO_ENABLED=0`），告别旧版 glibc 兼容问题；配套 GitHub Actions 自动编译并发布 `checksums.txt`，一键脚本强制校验 SHA256。

---

## 一键部署（Linux amd64 / arm64）

先将本项目推送到你的 GitHub 仓库（如 `guxi666/x-vault`）并打一个 tag（如 `v1.0.0`）触发 GitHub Actions 自动编译发布，随后在服务器上执行：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/guxi666/x-vault/main/scripts/install.sh)
```

卸载（保留 `/etc/x-vault` 配置与备份）：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/guxi666/x-vault/main/scripts/install.sh) uninstall
```

---

## 日常访问方式（默认最安全模式）

安装完成后，终端会打印端口、随机路径与初始密码。在你的**本机电脑终端**建立一条 SSH 端口转发：

```bash
ssh -N -L <面板端口>:127.0.0.1:<面板端口> root@<你的服务器IP>
```

然后在浏览器打开 `http://127.0.0.1:<面板端口>/p/<随机路径>/` 即可安全管理（全程走 SSH 加密隧道，面板端口无需对公网开放）。

---

## 常用运维命令

| 命令 | 说明 |
| :--- | :--- |
| `x-vault status` | 查看当前监听地址、端口、隐藏路径与 SSH 隧道命令 |
| `x-vault reset-password` | 重新生成 16 位随机强密码并使旧会话失效 |
| `x-vault set-port <PORT>` | 修改面板端口 |
| `x-vault set-path <PATH>` | 修改隐藏访问路径 |
| `x-vault set-listen <ADDR>` | 在 `127.0.0.1` 与 `0.0.0.0` 间切换 |
| `x-vault disable-2fa` | 紧急关闭 2FA 双因素认证 |
| `x-vault gen-reality` | 生成一组新的 X25519 REALITY 密钥对与 ShortID |
| `x-vault backup` | 立即备份状态配置到 `backups/` |

---

## 本地开发与预览

```bash
go test -v ./...
go run . serve --data-dir ./data
```
