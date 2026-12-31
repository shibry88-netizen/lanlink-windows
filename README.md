# LanLink for Windows

LanLink 的 Windows 被控端（Agent）：在局域网内通过 mDNS 广播自身，使用 6 位 PIN + X25519 与手机完成配对，提供 DTLS/SRTP 加密的 H.264 视频与 Opus 音频推流、RTX/NACK 重传、主备媒体通道热切换与弱网自适应，并附带面向普通用户的免 UAC 安装程序。

- 语言 / 工具链：Rust 2021（零第三方依赖，纯 `std`）· Cargo Workspace · Inno Setup 6
- 目标系统：Windows 10 1809+ / Windows 11 x64
- 配套 Android 控制端：[lanlink-android](https://github.com/shibry88-netizen/lanlink-android)

## 目录结构

```
lanlink-windows/
├── .github/workflows/windows-ci.yml   # CI：单测、Release 构建、安装程序打包、标签发布
├── Cargo.toml                         # Workspace 根（release 开启 LTO / strip）
├── crates/
│   ├── core/                          # 帧编解码、JSON、会话状态机、自适应档位、剪贴板 owner、配置
│   ├── discovery/                     # mDNS/DNS-SD 报文编解码与 UDP 5353 守护线程
│   ├── media/                         # 加密原语、DTLS-profile、SRTP、RTP/H.264、RTX/NACK、通道切换、弱网状态机
│   └── windows-agent/                 # Agent 可执行程序：握手、媒体循环、Win32 输入注入、服务安装
├── installer/
│   ├── LanLink.iss                    # Inno Setup 6 脚本：per-user、免 UAC、仅 1 个选项页
│   ├── defaults.toml                  # 默认配置（端口 47830、剪贴板只读、自动同步关）
│   ├── build_installer.bat            # 一键调用 ISCC 生成安装包
│   └── output/                        # 安装包输出目录（已 gitignore）
└── proto/lanlink.proto                # 控制面协议 Schema（与 Android 端共享契约）
```

## CI 工作流（`.github/workflows/windows-ci.yml`）

| 触发条件 | 执行内容 | 产物 / 结果 |
|---|---|---|
| push 到 `main` | `windows-latest` 安装 stable Rust（`x86_64-pc-windows-msvc`）→ `cargo test --workspace --all-targets` → `cargo build --workspace --release` → 安装 Inno Setup 6 并调用 `installer\build_installer.bat` | Actions Artifact `lanlink-windows-x64`（`lanlink-agent.exe` + `LanLink-Setup-1.0.0.exe`，保留 14 天） |
| Pull Request 指向 `main` | 同上，作为合并门禁 | 构建日志与测试结果 |
| push `v*` 标签（如 `v1.0.0`） | 先执行构建，再创建 GitHub Release | Release 附件：`lanlink-agent.exe`、`LanLink-Setup-1.0.0.exe` |
| 手动触发（Actions → Run workflow） | 同 push `main` | 同上 |

配置要点：默认 `permissions: contents: read`，仅发布 Job 申请 `contents: write`；`concurrency` 取消同分支旧任务；Cargo 构建缓存由 `Swatinem/rust-cache@v2` 托管；全程无需任何 Secrets，Fork 的 PR 也能完整跑通。

## 本地构建

```powershell
cargo test --workspace          # 单元测试（含加密标准向量、SRTP/RTP、RTX、健康状态机）
cargo build --workspace --release
# 产物：target\release\lanlink-agent.exe

# 生成安装包（需先安装 Inno Setup 6）
installer\build_installer.bat
# 产物：installer\output\LanLink-Setup-1.0.0.exe
```

Agent 常用参数：

```
lanlink-agent                 启动 Agent（默认读取 %APPDATA%\LanLink\config.toml，缺失时写入默认配置）
lanlink-agent --verbose       输出握手与媒体日志
lanlink-agent --prefer-level 3  指定首选画质档位（0–4）
lanlink-agent --stream-file sample.h264  推送指定 H.264 Annex-B 文件用于媒体通道验证
lanlink-agent --install-service / --uninstall-service  注册或移除开机自启（需管理员）
```

安装包特性：安装到 `%LOCALAPPDATA%\Programs\LanLink`，普通用户双击即可，无 UAC 弹窗；默认勾选桌面快捷方式，开机自启默认关闭，剪贴板双向自动同步默认关闭；重装不覆盖已有 `config.toml`。

## 当前状态与限制

- 媒体采集（DXGI Desktop Duplication / WGC）与 H.264 硬编码尚未接入，当前推流依赖 `--stream-file` 提供的 Annex-B 码流；握手、加密通道、SRTP/RTP、RTX/NACK、主备切换与弱网状态机均已实现并有单元测试覆盖。
- 协议细节见 [proto/lanlink.proto](proto/lanlink.proto)，端口与弱网策略见各 crate 内注释与配套设计文档。
