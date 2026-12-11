---
name: proxy-capsule
description: 通过任务自己的 SOCKS5 会话访问需要 VPN 的 HTTPS 服务。使用配置目录中的最新 Clash/Mihomo YAML 或 OpenVPN OVPN，也可使用用户当次指定的文件。支持 curl、Playwright CLI、Chrome DevTools MCP 和专用浏览器。
---

# 隔离 VPN 排查

找到本机的 proxy-capsule（Windows 为 proxy-capsule.exe）和它相邻的 vpn_proxy.py。命令来源不明确时，先找工具的安装目录，再读项目 README.md。

1. 用户指定配置时使用该文件。否则使用工具的用户配置目录，运行 profiles 查看自动选择顺序。
2. 在标准输入保持打开的独立命令会话运行 proxy-capsule proxy，按需指定 --profile 或 --directory。轮询 JSON Lines，仅在读到 ready 后取 proxyUrl。
3. 优先使用服务的专用只读接口。curl 用 --socks5-hostname。需要页面时，优先接管已经走本次代理的浏览器扩展或 Chrome DevTools MCP 会话，或者用 Playwright CLI 配置独立会话的 SOCKS5 地址。登录在目标服务页面完成。
4. 保持系统与日常浏览器网络配置。公司 Git SSH 按各仓现有规则执行。生产数据只走各仓授权的只读入口。
5. 完成后关闭任务自己的浏览器和调试会话，向代理标准输入发送 stop，再等进程退出。
