# TraffKiller — Traffmonetizer Removal Tool / Traffmonetizer 专杀工具

[English](#english) | [中文](#中文)

**Latest release / 最新下载: [TraffKiller v0.1.0](https://github.com/JuShuInfo/TraffmonetizerKILL/releases/tag/v0.1.0)**

---

<a name="english"></a>

## English

**TraffKiller** is a standalone removal tool for **Traffmonetizer**, a bandwidth-sharing
client (operated by Bytemarket OU) that is frequently installed without informed consent —
dropped by the `NetworkHelper.exe` campaign, bundled with "Repocket", or installed as a
plain PUA. It scans, scores and permanently removes the client and all of its persistence
mechanisms in one pass.

### What it detects

- Official Traffmonetizer client (rule base tested against `1.1.3.42`)
- Attacker dropper campaigns (`NetworkHelper.exe`, port-769 local tunnel abuse)
- Bundled installers ("Repocket" payloads)
- Persistence: Run-key autostart, scheduled tasks, service entries, uninstall keys,
  AppData payload directories, firewall exceptions, browser/OS proxy leftovers

### Design

- Pure C++17, statically linked (`/MT`) — **single EXE, no installer, no runtime deps**
- Native Win32 GUI, requests administrator elevation via manifest
- Three scan depths, five-level risk scoring, evidence shown before any action
- Permanent deletion (no quarantine) — by design; system configuration is backed up first
- Mandatory post-cleanup rescan with 5–10 minute network monitoring
- Reports exported as HTML / JSON / TXT, secrets (tokens) redacted
- Fully offline — no telemetry, nothing is uploaded anywhere

### Usage

1. Download `TraffKiller_x64.exe` from [Releases](../../releases)
2. Right-click → **Run as administrator**
3. Scan → review findings → Clean → let the rescan finish

> Windows SmartScreen / antivirus may flag an unsigned binary that deletes files and edits
> the registry. This is expected for removal tools; the full source is in this repository —
> build it yourself if you prefer.

### Build

Requires Visual Studio 2022 (MSVC), CMake ≥ 3.25 and Ninja:

```bat
cd TraffKiller
build.bat
```

Output: `build\TraffKiller_x64.exe`

---

<a name="中文"></a>

## 中文

**TraffKiller** 是一款 **Traffmonetizer 专杀工具**。Traffmonetizer 是由 Bytemarket OU 运营的
带宽共享客户端，经常以"不知情安装"的方式进入用户电脑——通过 `NetworkHelper.exe` 投放器、
"Repocket" 捆绑包，或作为普通 PUA 静默安装。本工具一次性完成扫描、判定与彻底清除。

### 检测范围

- Traffmonetizer 官方客户端（规则库基于 `1.1.3.42` 验证）
- 攻击者投放活动（`NetworkHelper.exe`、本地 769 端口隧道滥用）
- 捆绑安装包（"Repocket" 载荷）
- 持久化项：Run 键自启、计划任务、服务、卸载键、AppData 载荷目录、防火墙例外、浏览器/系统代理残留

### 设计特点

- 纯 C++17 静态编译（`/MT`）——**单文件 EXE，免安装、无运行库依赖**
- 原生 Win32 GUI，通过 manifest 申请管理员权限
- 三档扫描深度、五级风险评分，任何删除动作前均展示证据
- 直接永久删除（无隔离区）——设计如此；系统配置项删除前自动备份
- 清理后强制复扫，并持续监控网络 5–10 分钟确认无复活
- 报告导出 HTML / JSON / TXT，token 等敏感信息自动脱敏
- 完全离线运行——无任何遥测，不上传任何数据

### 使用方法

1. 从 [Releases](../../releases) 下载 `TraffKiller_x64.exe`
2. 右键 → **以管理员身份运行**
3. 扫描 → 查看命中项 → 清理 → 等待复扫完成

> 未签名的删除类程序可能被 SmartScreen / 杀毒软件报警，属正常现象。完整源码在本仓库中，
> 介意者可自行编译。

### 编译

需要 Visual Studio 2022（MSVC）、CMake ≥ 3.25、Ninja：

```bat
cd TraffKiller
build.bat
```

产物：`build\TraffKiller_x64.exe`

---

## Disclaimer / 免责声明

This tool is for defensive purposes only. Use it on machines you own or are authorized to service.
本工具仅用于安全防护目的，请在自己拥有或有权维护的设备上使用。

欢迎大家交流

发现了新的病毒路径

2026.12.30发现这个恶意程序的变种非常多，又发现了很多随机的选项，稍后会整理到特征库