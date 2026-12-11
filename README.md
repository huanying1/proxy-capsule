# Proxy Capsule

一个可单独启动 SOCKS5 代理的桌面工具和命令行工具。网页浏览器或自动化客户端使用该代理，系统代理和默认路由仍由操作系统管理。

![使用示例数据的桌面界面](docs/desktop-preview.png)

## 桌面

- 在界面里设置配置目录，或直接拖入一个配置文件。
- 自动模式在同一个目录识别 .yaml、.yml、.ovpn，按修改时间选最新。手动选择会使用指定文件。
- 启动代理后，点击常用网页会在本次专用浏览器中打开标签页。需要多窗口时使用「新窗口」。也可以把本次 SOCKS5 地址交给其他客户端。
- 如果旧会话窗口仍占用浏览器配置，重新连接会用独立的可用配置打开窗口。该配置首次访问需要重新登录。关闭浏览器窗口后代理仍可使用，直到在工具内断开或关闭工具。
- 常用网页保存在本地用户配置目录。关闭程序会清理它启动的代理和浏览器。

YAML 使用独立 Mihomo 进程，保留输入文件中的代理与路由规则。Mihomo 可通过 PATH 或桌面设置指定。需要复现 Clash 中叠加的规则时，读取合并后的配置文件。OVPN 通过 OpenVPN 和 Linux 网络命名空间隔离，在 Windows 使用 WSL Ubuntu。Linux 上的 OpenVPN CLI 需要创建网络命名空间和配置 TUN 的权限。Windows 专用浏览器优先使用 Edge，找不到时使用 Chrome。

## 命令行

把 CLI 和 vpn_proxy.py 放在同一目录。Windows 使用 proxy-capsule.exe，Linux 使用 proxy-capsule。

~~~text
proxy-capsule profiles --directory <配置目录>
proxy-capsule check-profile --profile <配置文件>
proxy-capsule proxy --directory <配置目录>
proxy-capsule proxy --profile <配置文件> --mihomo <Mihomo可执行文件>
~~~

指定 --profile 时按该文件运行。省略时从 --directory 或用户设置中选择最新配置。Mihomo 不在 PATH 时可以用 --mihomo 显式指定。需要为 YAML 提供本地 GeoIP 数据时，可传 --geodata-directory。Linux 以提权会话运行 OVPN 时，建议同时指定绝对配置路径。

profiles 返回一个 JSON 数组。proxy 在前台输出 JSON Lines。保持标准输入打开，读取 event 为 ready 的消息并使用 proxyUrl。发送 stop 加换行或关闭标准输入可以结束会话。Windows OVPN 使用已配置的 WSL Ubuntu，Linux OVPN 使用本地环境。

~~~json
{"event":"ready","format":"clash","port":12345,"proxyUrl":"socks5://127.0.0.1:12345"}
~~~

以实际端口替换示例值。curl 使用 --socks5-hostname 让代理解析目标域名。Playwright CLI 可把 proxyUrl 放进 browser.launchOptions.proxy.server，然后启动独立会话。Chrome DevTools MCP 可连接已走该代理的浏览器，或启动传入 --proxy-server 的独立 Chrome。浏览器扩展需要在专用浏览器配置中启用。

## 构建

需要 Go 和 Rust。桌面端另外需要对应系统的 Tauri [构建依赖](https://v2.tauri.app/start/prerequisites/)。

Windows 在仓库根执行：

~~~powershell
New-Item -ItemType Directory -Force dist | Out-Null
go -C cli build -o ../dist/proxy-capsule.exe .
cargo build --release --locked --manifest-path desktop/src-tauri/Cargo.toml
Copy-Item desktop/src-tauri/target/release/proxy-capsule-desktop.exe dist/ProxyCapsule.exe
Copy-Item vpn_proxy.py dist/
~~~

双击 dist/ProxyCapsule.exe 启动桌面窗口。部署时保留同目录的 proxy-capsule.exe 和 vpn_proxy.py。

Linux 在仓库根执行：

~~~sh
mkdir -p dist
go -C cli build -o ../dist/proxy-capsule .
cp vpn_proxy.py dist/
~~~

Linux 桌面源码使用同一个 Tauri 项目。装好 Linux 平台依赖后构建，并把桌面二进制放到 dist 与 CLI 相邻。

## Codex Skill

[skills/proxy-capsule/SKILL.md](skills/proxy-capsule/SKILL.md) 提供可复用的隔离代理流程。把该 Skill 安装到本机的 Codex skills 目录后，可通过 $proxy-capsule 调用。
