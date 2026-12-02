<h1 align="center">baidunetdisk-accelerator</h1>

<p align="center">
  <strong>百度网盘客户端加速下载工具（架构重构与安全加固版）</strong><br>
  <sub>无限加速券 · 无限加速时间 · X.509 域名约束 CA · SSRF 防护 · 日志自动脱敏</sub>
</p>

<p align="center">
  <a href="https://github.com/llzlau/baidunetdisk-accelerator">项目地址</a> ·
  <a href="https://github.com/llzlau/baidunetdisk-accelerator/releases">Releases</a> ·
  <a href="CHANGELOG.md">更新日志</a> ·
  <a href="LICENSE">许可证</a>
</p>

<p align="center">
  <a href="https://github.com/llzlau/baidunetdisk-accelerator/releases"><img alt="Release" src="https://img.shields.io/github/v/release/llzlau/baidunetdisk-accelerator?display_name=tag&sort=semver"></a>
  <img alt="License" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white">
</p>

> [!IMPORTANT]
> **衍生项目与上游致谢声明**：本项目（`baidunetdisk-accelerator`）是基于上游开源项目 [Futureppo/fuck_baidunetdisk](https://github.com/Futureppo/fuck_baidunetdisk)（基线提交 `c59c0f0`）进行深度架构重构与安全加固的衍生分支，继续遵循 **PolyForm Noncommercial License 1.0.0** 协议发布，并完整保留上游版权声明（`Required Notice: Copyright (c) 2026 Futureppo`）与《免责声明》。

---

> [!WARNING]
> **使用前必读：** 本工具会安装本地 CA 证书、修改客户端代理或系统 hosts、监听本地端口，并结束/重启百度网盘客户端进程，属于高权限、高风险操作。请务必阅读下方完整《免责声明》；继续使用即视为你已阅读并同意本声明。

## 免责声明

> 请在使用前完整阅读本声明。你下载、运行或继续使用本工具，即表示你已理解并自愿接受以下全部内容；如不同意，请立即停止使用并删除本工具及相关文件。

1. **非官方性质**：本项目为个人开源项目，与百度公司及百度网盘官方无任何关联，不代表、也未获得其授权、认可或支持。文中涉及的名称、商标归其各自权利人所有。
2. **使用目的**：本工具仅供个人学习、研究与技术交流使用，严禁用于商业用途、二次售卖、代下载、非法牟利，或任何违反法律法规及公序良俗的用途。
3. **服务条款风险**：使用本工具可能违反百度网盘的用户协议、服务条款或运营规则，可能导致限速、功能受限、会员权益异常、账号被警告或封禁等后果。
4. **数据与账号风险**：本工具使用本地代理和 HTTPS 中间人证书，并对指定请求进行重写。该机制存在被滥用、配置错误或证书私钥泄露的风险，可能造成下载中断、文件损坏、数据丢失、隐私泄露或账号信息暴露。请勿在不受信任的网络或设备上使用，并自行做好数据备份。
5. **系统与设备风险**：程序会安装本地 CA 证书、修改客户端代理配置或 `/etc/hosts`、监听本地端口，并结束/重启百度网盘进程，可能与安全软件、防火墙、其他代理或既有证书环境冲突，造成网络异常或系统不稳定。
6. **法律责任**：请在所在国家或地区法律允许的范围内使用。因使用或无法使用本工具产生的任何直接或间接后果、纠纷或法律责任，均由使用者自行承担，作者及贡献者不承担任何责任。
7. **无担保**：本工具按“现状”提供，不保证可用性、稳定性、安全性或适用性，不提供任何明示或暗示的担保，也不承诺修复问题或持续更新。
8. **责任限制**：在适用法律允许的最大范围内，作者及贡献者不对因使用本工具导致的账号损失、数据丢失、设备损坏、收益损失或其他任何直接或间接损失负责。
9. **使用确认**：程序启动时会展示本声明并要求输入“同意”或 `y` 确认；未确认将直接退出。继续使用视为你已阅读、理解并同意本声明。
10. **清理义务**：停止使用后，请按“配置与清理”章节执行 `-uninstall` 完成运行时恢复、证书信任移除和状态清理，避免残留配置影响后续使用。

---

实测单张提速券超过约 5 分钟下载会降速，重新开一张券继续用就可以了，建议将单次时长设置为小于 300 秒。

## 架构优化与安全加固清单 (Compared to Upstream)

相较上游 [Futureppo/fuck_baidunetdisk](https://github.com/Futureppo/fuck_baidunetdisk) (`c59c0f0`)，本版本完成了以下架构解耦与纵深安全加固：

| 类别 | 加固 / 优化项 | 上游现状与风险 | 本版本实现细节 |
| --- | --- | --- | --- |
| **PKI / 证书安全** | X.509 Name Constraints & 短生命周期 CA | 无域名约束的长效本地 CA，一旦私钥泄露可签发任意域名证书 | 强制设置 `PermittedDNSDomainsCritical: true`、`PermittedDNSDomains: ["pan.baidu.com"]`、`MaxPathLenZero: true`；CA 有效期缩短为 1 年、叶证书缩短为 30 天；启动时自动校验并在检测到旧版无约束/过期/公私钥不匹配 CA 时自动重新生成 |
| **网络安全** | SSRF / 开放代理 / 自环防护 | `CONNECT` 隧道缺乏目标地址与端口校验，存在本地端口探测与自环死锁风险 | 新增 `validateTunnelTarget`，基于 `net.SplitHostPort` 兼容 IPv6，拦截回环（`127.0.0.0/8`、`::1`、`localhost`）、未指定地址（`0.0.0.0`、`::`）、链路本地/云元数据地址（`169.254.0.0/16`、`fe80::/10`）、代理自环端口以及非 Web 端口（仅放行 `80/443/8080/8443`） |
| **隐私与稳定性** | 有界错误日志 & 凭证自动脱敏 (`-debug-raw-log`) | 全量缓冲错误响应正文（大响应易 OOM），且日志明文输出 `bduss`/`bdstoken`/`sign` 等敏感参数 | 引入 `loggingBody`（最大日志采样 `4096` 字节，全量字节无损透传客户端，杜绝 OOM）；`redactURI` / `redactText` 默认对 `bduss`、`bdstoken`、`stoken`、`access_token`、`token`、`sign`、`cookie`、`cuid`、`devuid`、`rand`、`uk`、`pan_token`、`passwd`、`password` 等敏感字段自动脱敏；仅在显式指定 `-debug-raw-log` 时输出原始日志 |
| **并发与性能** | 共享 MITM HTTP/2 服务 (`chanListener`) | 每个 `CONNECT` MITM 连接独立构造并运行 `http.Server`，资源开销大且关闭难以统一收敛 | 通过 `chanListener` 将接管的 TLS 连接统一投递至单一共享 HTTP/2 MITM `http.Server`；`LimitListener` 满载丢弃连接时增加限频告警日志 |
| **HTTP 协议规范** | 零拷贝正文重写 & RFC 7230 逐跳头处理 | `strings.NewReader(string(body))` 产生额外内存拷贝；逐跳头清理不完整；`rewriteGuide` 存在文案错别字与硬编码时间戳 | 统一 Windows/Unix 重写管线 `proxyEngine`，使用 `bytes.NewReader(body)` 零拷贝回放；`copyHeaders` 按 RFC 7230 清理标准逐跳头及 `Connection` 动态声明头；修复 `rewriteGuide` 文案（“你有10个极速下载券待使用”）与动态起止时间戳，并校验 `consumeBody` 随机数读取错误 |
| **连接生命周期** | WebSocket Upgrade FD 泄漏与缓冲丢失修复 | 升级连接未保证关闭、非 101 响应体未释放、`bufio.Reader` 预读字节丢失、双向转发 goroutine 泄漏 | `handleUpgrade` 统一 `defer conn.Close()`、非 101 立即关闭响应体、利用 `io.MultiReader(br, conn)` 无损保留已缓冲字节，并通过 `CloseWrite()` 半关闭 + `sync.WaitGroup` 干净排空双向流 |
| **进程安全** | 跨平台 PID 复用 TOCTOU 防护 | 结束客户端进程前未复核 PID 归属，存在 PID 复用误杀其他进程的风险 | Windows 校验进程镜像路径、macOS 通过 `ps` 校验可执行文件、Linux 校验 `/proc/<pid>/exe`，仅在目标进程仍归属百度网盘时发送终止信号 |
| **Windows 健壮性** | 句柄泄漏、互斥锁与文件重命名重试修复 | 进程快照/互斥锁句柄管理存在泄漏或竞态，杀毒软件占用文件时原子替换易失败 | 修复 Windows API 句柄释放与 `CreateMutex` 单实例锁处理，强化 `filetxn` 原子重命名重试与安全回滚 |
| **Unix DNS 安全** | 动态 TTL 缓存 & `crypto/rand` TXID | 上游 DNS 缓存策略僵化、事务 ID 熵不足 | Unix 本地 DNS 解析遵循上游记录真实 TTL 动态缓存，并使用 `crypto/rand` 生成不可预测的 DNS TXID |
| **Linux 生态兼容** | 多发行版 CA 信任库 & 非 root 沙箱保留 | 仅硬编码 Debian/Ubuntu CA 路径，且无条件追加 `--no-sandbox` 削弱 Electron 隔离 | 自动探测并适配 Debian/Ubuntu（`update-ca-certificates`）、RHEL/Fedora/CentOS（`update-ca-trust extract`）与 Arch Linux（`trust extract-compat`）；仅在以 `root` 身份启动时附加 `--no-sandbox`，普通用户保留完整 Electron 沙箱 |

## 支持平台

| 平台 | 接管方式 | 权限 | 客户端代理 |
| --- | --- | --- | --- |
| Windows | 客户端代理指向本地随机端口 | 当前用户 | 自动配置 |
| macOS | `/etc/hosts` + 本地 80/443 | `sudo` | 需设置为“不使用代理” |
| Linux | `/etc/hosts` + 本地 80/443 | `sudo` | 需设置为“不使用代理” |

> **注意**：Windows 版本已实机测试；macOS/Linux 版本已完成多平台交叉编译与静态/竞态检查，欢迎在实机环境验证后反馈问题。

## 环境要求

- Windows 10 / Windows 11，x64、x86 或 ARM64。
- macOS Intel 或 Apple Silicon，百度网盘 App 位于 `/Applications` 或 `~/Applications`。
- Linux x64 或 ARM64（支持 Debian/Ubuntu、RHEL/Fedora/CentOS、Arch Linux 系统 CA 存储），百度网盘客户端位于 `/opt/baidunetdisk/baidunetdisk`。
- macOS/Linux 需要 `sudo`，并确保 80、443 端口未被占用。
- 从源码构建需要 Go 1.26 或更高版本。

## 使用

可使用 `-restore` 恢复配置；`-uninstall` 默认需要交互确认，脚本中可加 `-yes` 跳过。

> [!NOTE]
> 本版本默认对请求 URI 与错误响应正文中的常见凭证字段自动脱敏，并将错误响应日志采样截断至 4096 字节。如需排查底层协议问题，可显式传入 `-debug-raw-log` 输出原始未脱敏日志（提交 Issue 前请务必手工清理敏感信息）。

### Windows

1. 从 **Releases** 下载 `baidunetdisk-accelerator-windows-*.exe`。
2. 确认百度网盘客户端已安装并已登录。
3. 运行程序，输入提速时长；默认 600 秒，建议 300 秒。
4. 首次运行会弹出证书安装确认，选择“是”以信任受 `pan.baidu.com` 域名约束的本地 CA。
5. 程序会自动搜索并重启客户端。找不到时，可输入安装目录或 `BaiduNetdisk.exe` 路径，也可以选择自己启动客户端。
6. 在客户端中点击提速入口并使用提速券。控制台可输入下一张券的秒数，回车后立即生效；下载结束后在控制台按回车，程序会恢复代理配置。

### macOS

```bash
chmod +x baidunetdisk-accelerator-darwin-arm64
sudo ./baidunetdisk-accelerator-darwin-arm64
```

Apple Silicon 使用 `darwin-arm64`，Intel Mac 使用 `darwin-x64`。如被 Gatekeeper 拦截，请在“系统设置 → 隐私与安全性”中允许运行。

启动后请将百度网盘代理设置为“不使用代理”。结束后按回车或 `Ctrl+C`，程序会恢复 `/etc/hosts` 并重启客户端。

### Linux

```bash
chmod +x baidunetdisk-accelerator-linux-x64
sudo ./baidunetdisk-accelerator-linux-x64
```

ARM64 设备使用 `baidunetdisk-accelerator-linux-arm64`。启动后同样请将客户端代理设置为“不使用代理”。结束后按回车或 `Ctrl+C`，程序会恢复 `/etc/hosts` 并重启客户端。

## 命令行参数

```text
baidunetdisk-accelerator[.exe] [-seconds N] [-debug-raw-log] [-restore] [-uninstall [-yes]] [-force-hosts-backup]
```

| 参数 | 说明 |
| --- | --- |
| `-seconds N` | 提速时长，单位为秒；不填写或小于等于 0 时运行时提示输入。 |
| `-debug-raw-log` | 调试开关：关闭自动脱敏，输出原始请求 URI 与错误响应正文（默认关闭）。 |
| `-restore` | 恢复本次运行记录的代理配置或 `/etc/hosts`，并仅在客户端原先正在运行且为自动模式时重启客户端。 |
| `-uninstall` | 完整卸载：恢复运行时配置，移除本工具安装的系统/客户端证书信任与追加块，删除 CA、操作记录和备份。 |
| `-yes` | 配合 `-uninstall` 跳过交互确认，供脚本使用。 |
| `-force-hosts-backup` | 仅 Unix 可用：显式使用 `/etc/hosts.fuck_baidunetdisk.bak` 覆盖当前 hosts，会丢弃之后的修改；默认绝不使用。 |

macOS/Linux 使用 `-restore` 或 `-uninstall` 时同样需要 `sudo`：

```bash
sudo ./baidunetdisk-accelerator-linux-x64 -restore
sudo ./baidunetdisk-accelerator-linux-x64 -uninstall
```

程序同一时间只允许一个实例运行；`-restore` 和 `-uninstall` 也使用同一把锁，发现实例占用时会拒绝执行。

退出码：`0` 成功；`1` 初始化或运行失败且已回滚；`2` 恢复或卸载不完整，配置或信任仍处于修改状态；`3` 配置已恢复但客户端重启失败。

## 客户端路径

- Windows：自动搜索 `%APPDATA%\baidu\BaiduNetdisk`、`%LOCALAPPDATA%` 和 `%ProgramFiles%` 下的常见安装目录；找不到时可手动输入路径。
- macOS：搜索 `/Applications/*.app` 和 `~/Applications/*.app`，匹配名称包含 `BaiduNetdisk` 或 `百度网盘` 的应用。
- Linux：固定查找 `/opt/baidunetdisk/baidunetdisk`。

## 配置与清理

为保证与上游历史安装环境的平滑迁移和清理兼容，本工具沿用 `fuck_baidunetdisk` 证书 CN 与本地数据目录名称。

### Windows

涉及以下位置：

- `%LOCALAPPDATA%\fuck_baidunetdisk\`：本地 CA 与客户端状态。
- `%APPDATA%\baidu\BaiduNetdisk\users\ProxySetting.ini`：客户端代理配置，保留 `.speedup-backup` 备份。
- 客户端目录下的 `cacert.pem`：追加本地 CA，保留 `.speedup-backup` 备份。
- 当前用户 `Root` 证书存储区：安装 `fuck_baidunetdisk Local CA`（已施加 `pan.baidu.com` Name Constraints）。

清理（推荐）：

1. 执行 `baidunetdisk-accelerator.exe -uninstall` 并按提示确认；脚本中可使用 `-uninstall -yes`。
2. 该命令会恢复代理配置、移除客户端 `cacert.pem` 中追加的 CA 块、删除当前用户 `Root` 证书存储区中的 `fuck_baidunetdisk Local CA`，并删除 `%LOCALAPPDATA%\fuck_baidunetdisk`。
3. 如曾手动修改过配置，`-uninstall` 只移除本工具添加的内容，不会覆盖你后来新增的设置。

如无法运行程序，可手动恢复 `ProxySetting.ini`、从“管理用户证书”中删除 `fuck_baidunetdisk Local CA`，并删除 `%LOCALAPPDATA%\fuck_baidunetdisk`。

### macOS / Linux

涉及以下位置：

- `/etc/hosts`：写入 `# fuck_baidunetdisk begin/end` 标记。
- `/etc/hosts.fuck_baidunetdisk.bak`：hosts 原始备份。
- `~/.fuck_baidunetdisk/`：本地 CA 与证书文件；使用 `sudo` 时位于 root 用户家目录，macOS 通常为 `/var/root/.fuck_baidunetdisk`，Linux 通常为 `/root/.fuck_baidunetdisk`。
- macOS 系统钥匙串或 Linux 系统 CA 目录：安装 `fuck_baidunetdisk Local CA`（已施加 `pan.baidu.com` Name Constraints）。

清理（推荐使用完整卸载）：

```bash
# macOS
sudo ./baidunetdisk-accelerator-darwin-arm64 -uninstall

# Linux
sudo ./baidunetdisk-accelerator-linux-x64 -uninstall
```

`-uninstall` 会恢复 hosts、移除客户端 `cacert.pem` 中追加的 CA 块，并从 macOS 系统钥匙串或 Linux 系统 CA/NSS 中删除本工具的证书，最后删除 CA、操作记录和备份。失败时会保留操作记录与私钥以便重试并返回非零。

如无法运行程序，可手动恢复 `/etc/hosts` 中的标记块，并按系统执行：

```bash
# macOS
sudo security delete-certificate -c "fuck_baidunetdisk Local CA" /Library/Keychains/System.keychain
sudo rm -rf /var/root/.fuck_baidunetdisk

# Linux (Debian / Ubuntu)
sudo rm -f /usr/local/share/ca-certificates/fuck_baidunetdisk.crt
sudo update-ca-certificates
sudo rm -rf /root/.fuck_baidunetdisk

# Linux (RHEL / Fedora / CentOS)
sudo rm -f /etc/pki/ca-trust/source/anchors/fuck_baidunetdisk.crt
sudo update-ca-trust extract
sudo rm -rf /root/.fuck_baidunetdisk

# Linux (Arch Linux)
sudo rm -f /etc/ca-certificates/trust-source/anchors/fuck_baidunetdisk.crt
sudo trust extract-compat
sudo rm -rf /root/.fuck_baidunetdisk
```

## 常见问题

**macOS/Linux 提示需要 `sudo`**

macOS/Linux 两套实现需要修改 `/etc/hosts`、监听 80/443 并安装系统 CA，必须以 root 运行。

**提示 80 或 443 端口被占用**

先停止占用端口的服务，例如本机 Web 服务器、反向代理或 Docker 端口映射。

**客户端无法联网或提速失败**

确认客户端代理设置为“不使用代理”。如果仍然失败，检查客户端资源目录下的 `cacert.pem` 是否包含本地 CA，并确认系统 CA 已安装。若曾安装过上游旧版无约束 CA，本版本启动时会自动重建为带域名约束的新 CA，请重新确认系统证书信任。

**提示未找到百度网盘客户端**

Windows 会进入路径选择流程。macOS 请确认 App 位于 `/Applications` 或 `~/Applications`；Linux 请确认客户端位于 `/opt/baidunetdisk`。

**退出后配置没有恢复**

执行 `-restore`。程序会读取本次操作记录并按记录恢复代理配置或 `/etc/hosts`；恢复失败时不会打印成功，会保留操作记录并返回非零，可重试。若配置已恢复但客户端重启失败，退出码为 `3`，可手动启动客户端或再次执行 `-restore`。

**hosts 标记损坏**

程序检测到 begin/end 标记不配对、重复或顺序错误时会中止并保持 `/etc/hosts` 不变。确认需要丢弃后续修改后，才可使用 `-force-hosts-backup` 按备份覆盖。

**安全软件告警**

程序会修改证书信任区、系统 hosts 或客户端代理配置，并结束/重启客户端进程，可能触发启发式告警。请确认来源与代码后再决定是否放行。

## 反馈

提交 Issue 前请确认使用最新 Release，并提供操作系统、架构、百度网盘版本、程序版本和复现步骤。请勿粘贴账号、Cookie、Token 等敏感信息（如开启了 `-debug-raw-log`，请务必手工脱敏）；涉及 macOS/Linux 的问题请注明发行版和完整终端输出。

## 开源协议

本项目基于 [Futureppo/fuck_baidunetdisk](https://github.com/Futureppo/fuck_baidunetdisk) 修改，继续采用 [PolyForm Noncommercial License 1.0.0](LICENSE)。允许个人学习、研究、实验、爱好项目以及非商业组织等非商业用途，**禁止任何商业用途**。修改或分发时须保留本协议及 `Required Notice`。
