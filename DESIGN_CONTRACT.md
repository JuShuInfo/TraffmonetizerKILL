首先声明，大部分代码是用的ai生成，人工干预了少部分，ai真的是很强大
# Traffmonetizer 专杀工具 · 设计契约（ADR）

- 版本：1.0（43 轮拷问共识，2026-12-21）
- 状态：待用户最终过目；本文档是后续开发的唯一依据，任何偏离须重新经用户审核
- 证据来源：官方安装器 1.1.3.42 逆向、服务器两次取证采集（TraffMonetizer_Audit / TM_Audit2_20261221_234106）、投放器 NetworkHelper.exe 逆向（含内嵌 1.1.3.41 载荷提取）

---

## 1. 项目目标

一个单文件、无依赖、纯原生 Win32 GUI 的 Windows 专杀/清理工具，尽可能全面地发现
Traffmonetizer 及其变种、关联投放器/守护程序/复发机制的所有蛛丝马迹，经用户确认后彻底清除，
并输出取证级报告。名称暂定 TraffKiller（不重要，可后改）。

## 2. 决策总表（43 轮，全部已确认）

| 轮 | 决定 | 内容 |
|----|------|------|
| 01 | C（42③修订） | 清理范围：TM 本体+变种+关联安装器/释放器/守护程序/复发机制+**同一投放器/守护链捆绑部署的组件**（如 Repocket、被静默安装的 Node.js 运行时，须有关联证据支撑）。独立安装的无关带宽共享软件只报告不清理。 |
| 02 | C | 深度清理+取证；历史痕迹只读取证，绝不删除历史证据。 |
| 03 | D | 支持 Win7–11 + Server 2008R2–2025；x86/x64/ARM64。 |
| 04 | A | 纯 C++17，静态编译（/MT），不依赖额外 DLL/LIB。 |
| 05 | A | 每架构独立单文件 EXE：TraffKiller_x86.exe / TraffKiller_x64.exe / TraffKiller_ARM64.exe。 |
| 06 | A | 纯原生 Win32 GUI，无 CLI 模式。 |
| 07 | A | manifest requireAdministrator；UAC 被拒则提示并退出。 |
| 08 | C | 快速/完整/深度三档扫描，默认深度。 |
| 09 | C | 扫描所有本地磁盘+可移动盘；不含网络共享；不解锁 BitLocker；不递归 junction/符号链接。 |
| 10 | C（42②增强） | 强特征+评分+关联判定；5 级：确认目标/高度疑似/可疑关联/历史痕迹/证据不足。弱特征单独永不判"确认"。增强：伪装 Run 值/计划任务 + ProgramData 可疑目录的**模式化**关联检测（不硬编码 SysServicesHelper 名字）；任务动作含隐藏 PowerShell 拉活逻辑加分。 |
| 11 | 用户改判 | **直接永久删除，无隔离区、不进回收站、不提供文件恢复**。 |
| 12 | 取消 | 隔离区设计整体取消。 |
| 13 | B | 仅备份系统配置（注册表/计划任务/服务，43 轮扩展含 Defender 排除项），绝不清理前备份目标文件本体。 |
| 14 | C | 完整深度静态引擎：PE/.NET 元数据、ASCII/UTF-16 字符串、资源、改名/无扩展名/假扩展名、ADS、相似性比对。 |
| 15 | C | 深度压缩包检测：ZIP/CAB/7z/RAR/TAR/GZ/ISO/WIM/NSIS/Inno/MSI/SFX/TM XOR 载荷；嵌套深度限制；不破解密码；压缩包内部命中只报告不直接清理。 |
| 16 | C | 进程关联+当前网络+历史网络（DNS 缓存/SRUM/事件日志/防火墙日志）；**不做内存扫描**。 |
| 17 | C | 深度持久化：Run/RunOnce/Policies/Winlogon/Shell/Userinit/AppInit/IFEO/服务 DLL/COM/WMI 订阅/Active Setup/GPO/计划任务 XML 动作内容分析。 |
| 18 | C | 深度历史：Prefetch/Amcache/ShimCache/UserAssist/MUICache/BAM-DAM/Recent/JumpList/LNK/USN/$LogFile/搜索索引/PS 历史/时间线。 |
| 19 | A | 仅 Windows 原生环境；不处理 Docker/WSL/VM 内部。 |
| 20 | C（42①扩展） | 用户 profile 覆盖：所有用户+域缓存 profile+Default 模板+**SYSTEM/LocalService/NetworkService 及 SysWOW64 对应服务账户 profile** 的 AppData。 |
| 21 | C | 分阶段事务化清理；清理后**强制复扫**。 |
| 22 | B | 仅清理期间临时网络阻断，结束自动恢复；不改 hosts/DNS/代理/路由；永不阻断 8.8.8.8 及 Cloudflare 段。 |
| 23 | C | 分级锁定处理：结束目标进程→Restart Manager→MoveFileEx MOVEFILE_DELAY_UNTIL_REBOOT→报告。状态区分：已删除/等待重启删除/删除失败/需人工。 |
| 24 | C | 分组确认+例外复核；最终汇总+二次确认；"高度疑似"默认不勾选。 |
| 25 | B | 清理后监控 5–10 分钟再退出，不常驻。 |
| 26 | D | HTML+JSON+TXT 三格式报告；报告中不出现明文 token。 |
| 27 | C | 自适应并发+资源上限；6 阶段扫描流水线。 |
| 28 | A | 规则完全内嵌；更新随新版本发布（无在线更新）。 |
| 29 | A | 仅基础功能测试。 |
| 30 | C | 单窗口主从 GUI：左侧分类导航、右侧证据详情、底部状态栏。 |
| 31 | B | 模块布局见 §4。 |
| 32 | B | CMake + MSVC，C++17，/MT，按架构分别构建。 |
| 33 | B | 第三方库最少化且必须可静态链接；优先 Windows 内置（CNG 哈希、WinVerifyTrust 签名校验等）。 |
| 34 | B | 统一错误模型；解析失败≠安全；不允许静默跳过，失败必须进报告。 |
| 35 | A | 无自我保护机制。 |
| 36 | A | 最小化采集；不上传任何数据；不落盘明文敏感信息。 |
| 37 | B | semver 版本号；内嵌构建/架构/规则版本信息。 |
| 38 | A | 不做代码签名。 |
| 39 | A | 仅内置关于页。 |
| 40 | B | 三阶段开发：核心查杀→深度检测→复杂场景。 |
| 42 | 全部同意 | ①第 20 轮服务账户 profile 扩展；②第 10/17 轮伪装持久化关联检测；③第 01 轮同投放器捆绑组件纳入清理。 |
| 43 | A | Defender 排除项：仅删除指向**已确认恶意路径**的排除项（HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths 及 Policy 键），删前按第 13 轮备份；Defender 服务停用/被策略禁用**只报告不自动启用**。 |

## 3. IOC 规则库（内嵌，随版本更新）

### 3.1 官方 Traffmonetizer（1.1.3.42 基准）

**文件哈希（SHA256，确认级，已从样本实测核对）**
| 文件 | 大小 | 哈希 |
|---|---|---|
| 官方安装器 Traffmonetizer.exe | 3,193,864 | `59a8e0bc6e664d2170f51eadb7e01810aa060a5f85229d292c667c684635a43f` |
| 内嵌载荷 payload.zip（解密后） | 2,721,535 | `25412ae6e1414e4890fd3aab4526d80b3bcb29f2784d99bba71e609e8c279559` |
| app\Traffmonetizer.exe | 687,112 | `47ef118f0283aa257c3f6171afbaf3cd9cea748ed1cc44a3a9dac770b0bae3b2` |
| app\Base.dll | 139,272 | `ef3d05c118c3f31854538355a11408016370022691d72e282fffc9f74e5feafc` |
| app\Uninstall.exe | 181,768 | `39f4f63721430550db0d2d5306d29a1aeaef002e30f76c04012af8f936ef65ae` |

**安装器结构特征（确认级）**
- .NET 4.6.1；资源混淆（PADPAD）；内嵌 ZIP 载荷 XOR 密钥 `Traffmonetizer-Payload-Encoding-v1`；1.1.3.42 载荷偏移 0x4717f（2,721,535 B，哈希见上表）。
- 命令行：`/d <dir>` 自定义目录；`/u /s /d` 更新模式**跳过**注册表/快捷方式/自启写入（静默部署形态）。

**落盘位置**
- 默认 `%APPDATA%\Traffmonetizer\app`（可被 /d 改到任意目录 → 必须全盘特征扫描）。
- 数据目录 `%APPDATA%\traffmonetizer\{settings.json,pid,storage.json,Installer.exe}`。
- repair.exe = 安装器副本；uninstall.exe → repair.exe /uninstall。
- 服务账户 profile 对应路径（42①）：systemprofile / LocalService / NetworkService 的 Roaming+Local，含 SysWOW64。

**持久化（官方形态）**
- Run 值名 `Traffmonetizer`（HKLM 或 HKCU\...\CurrentVersion\Run）。
- 卸载键 `{aee13073-b3b1-4bb8-a537-561790cbb6c4}`，DisplayName `TraffMonetizer`（HKLM/HKCU/WOW6432Node）。
- 开始菜单快捷方式 Traffmonetizer.lnk（含启动文件夹变体）。

**网络 IOC**
- `c1.dataimpulse.net/resolve` → `srv-XX.dataimpulse.net:769`（TLS）。
- `data.traffmonetizer.io/downloads/{latest,latest_critical,Installer.exe}`、`/api/app_user/set_action`。
- `/api/install_log`（token 明文 POST）。
- 内置 NsClient 直连 DNS 8.8.8.8（绕过 hosts → 第 22 轮禁止改 hosts 的依据之一）。
- 行为：60 秒更新轮询；崩溃自拉起；关闭到托盘。
- 签名者：Bytemarket OÜ（SSL.com EV）——签名+名称组合可作强特征。

### 3.2 攻击者投放器 NetworkHelper.exe（campaign，确认级）

| 项 | 值 |
|---|---|
| SHA256 | `e3019868c314ff655653d031c466a773483a9937376976a50abee04a556a68a3` |
| 大小 | 10,409,984 B |
| 构建 | Go 1.22.12 x64；PE 时间戳 0；含 .symtab；**无签名、无版本资源** |
| 路径 | `C:\ProgramData\SysServices\NetworkHelper.exe`（目录/文件名模式化检测，不硬编码单一路径） |
| 互斥体 | `Local\SysServicesBWMutex_v2` |
| 内嵌载荷 | 明文 ZIP，117 文件，基偏移 0x4cdd40（EOCD 0x9c7474）；含完整 TM 1.1.3.41 + 预置凭据 |
| C2/分发 | `http://3.35.171.58/repocket-node-win.zip`（AWS 韩国，裸 IP 纯 HTTP） |
| 运行时下载 | `https://nodejs.org/dist/v20.18.0/node-v20.18.0-x64.msi` + `msiexec /qn` 静默安装 |
| 防御规避 | `Add-MpPreference -ExclusionPath "%s"`；`powershell -WindowStyle Hidden -NonInteractive` |
| 符号特征 | main.{deployTM,deployRP,installPersistence,addExclusion,guard,xorDecrypt,tmToken,rpEmail,rpAPIKey,…} 组合 |
| 多用户部署 | CreateProcessAsUserW/GetProfilesDirectoryW/NetUserGetLocalGroups 等 API 组合 → SYSTEM+每用户各一份 |

**campaign 持久化（服务器实证）**
- 计划任务 `\SysServicesHelper`：SYSTEM、onstart、HIGHEST → NetworkHelper.exe。
- 计划任务 `\SysServicesWatchdog`：SYSTEM、每 5 分钟、隐藏 PowerShell `if (-not (Get-Process -Name "NetworkHelper")) { Start-Process ... -WindowStyle Hidden }`。
- HKCU Run `SysServicesHelper` → `C:\ProgramData\SysServices\NetworkHelper.exe`。
- **无**官方卸载键/Run 值/快捷方式（更新模式部署）→ 官方痕迹缺失不能判安全（第 34 轮）。

**内嵌 TM 1.1.3.41 载荷哈希（确认级）**
| 文件 | SHA256 |
|---|---|
| Traffmonetizer.exe | `ea7e2bad4d0d3d7a862ddf1bed0d5e8c3b81021e4e3e1235cdb73005da0a5e7a`（与服务器 systemprofile 副本完全一致） |
| Base.dll | `45338852adca97d28c334f8cc4b2409030db8f7c3b8cd4b8b6749b912f9d2fd9` |
| repair.exe | `7c794d927194b7fe9a6c0a72f719baff9b6b4559264dfcdd9476dec7f12ab295` |
| Uninstall.exe | `66ecd6a1e2a671262a765be94f3d2fe7da2f11a5cb560d651d57e5ffa2b87fe1` |

**预置凭据/同源特征（确认级）**
- settings.json Token = `G1cPdpZk2ReNuiFSY1VLvUwqRqN9N4kZsh/qp949HLg=`（攻击者账户，全网受害机共用）。
- storage.json id = `a9b2e8af-7807-4f4c-bfc0-719045d2e85c`（**固定预置 GUID**，正常安装为随机 → 极强同源特征）。
- 旧域名：`blnc.traffmonetizer.com/{resolve,api/install_log}`、`data.traffmonetizer.com/{downloads/...,api/app_user/set_action}`（现已失效；DNS 缓存/历史命中归"历史痕迹"级）。
- 植入时间参考：2026-09-11 16:43–16:44（该服务器文件创建时间）。

### 3.3 Repocket 捆绑组件（42③：关联清理，须投放器关联证据）

- 目录特征：投放器目录下 `repocket\`（package.json name=repocket-docker v1.1.46，`@geonode/repocket-peer-client`）。
- 凭据经 env `RP_EMAIL`/`RP_API_KEY` 或参数 `-e`/`-p` 注入；登录 app.repocket.co；断线 1–60s 随机重连。
- 攻击者 RP 凭据在投放器内 XOR 加密（main.xorDecrypt，密钥未还原）——开放项，不阻塞清理。
- 静默安装的 Node.js v20.18.0（`C:\Program Files\nodejs`）：仅在有关联证据（安装时间吻合/投放器字符串/MSI 缓存）时纳入清理候选，默认"可疑关联"级、不预勾选。
- 注意：repocket\.npmrc 含攻击者泄漏的 npm token——取证记录但报告脱敏（第 26/36 轮）。

### 3.4 模式化规则（42②，不硬编码名字）

- Run/RunOnce 值指向 `C:\ProgramData\<非知名目录>\*.exe` 且该 exe 无签名/无版本资源/Go 构建 → 加分。
- 计划任务动作含 `powershell -WindowStyle Hidden` + `Get-Process`/`Start-Process` 拉活组合 → 加分。
- 任务/Run/服务三者指向同一 ProgramData 目录 → 关联升级为"高度疑似"起步，叠加文件强特征可判"确认"。
- Defender 排除项路径与已确认目标路径重合 → 纳入清理（43）。
- 进程父子链：svchost(netsvcs)/explorer → 无签名 ProgramData exe → AppData\traffmonetizer\app\Traffmonetizer.exe → 确认级关联。

## 4. 架构与模块（第 31/32 轮）

```
src/
  app/        入口、生命周期、单实例
  gui/        主从单窗口（左分类导航/右证据详情/状态栏）、确认对话框、关于页
  core/       扫描调度（6 阶段流水线）、事务清理编排、错误模型
  detection/
    file/     静态引擎（PE/.NET/字符串/资源/ADS/改名/相似性）
    process/  进程树关联
    registry/ Run/卸载键/Defender 排除项等
    persistence/ 服务/任务 XML/WMI/COM/IFEO/Winlogon/GPO...
    network/  当前连接+DNS 缓存+SRUM+事件/防火墙日志
    archive/  压缩包/安装器容器/TM XOR 载荷
    history/  Prefetch/Amcache/ShimCache/USN/...（只读）
  scoring/    5 级判定+关联升级
  cleanup/    分级锁定处理、临时网络阻断、配置备份、复扫
  monitor/    清理后 5–10 分钟监控
  report/     HTML/JSON/TXT（token 脱敏）
  rules/      内嵌 IOC 规则库（§3）+规则版本
  platform/   Win7–11 API 兼容层、架构适配
  utils/      CNG 哈希、WinVerifyTrust、日志等
```

构建：CMake + MSVC，C++17，/MT，三架构各出单文件 EXE。第三方库最少化、必须可静态链接。

## 5. 关键流程约束

- 扫描 6 阶段（第 27 轮）：①存活进程/网络 → ②持久化 → ③文件系统 → ④压缩包/深度静态 → ⑤历史痕迹 → ⑥关联评分汇总。自适应并发+资源上限。
- 清理顺序（第 21/22/23 轮）：备份系统配置 → 临时网络阻断 → 结束目标进程/删除持久化 → 删除文件（分级锁定处理）→ 清理 Defender 排除项（43）→ 恢复网络 → **强制复扫** → 监控 5–10 分钟 → 报告。
- 确认交互（第 24 轮）：分组确认+例外复核；"高度疑似"默认不勾选；最终汇总二次确认后才执行删除。
- 错误模型（第 34 轮）：解析失败≠安全；一切失败进报告，不静默跳过。
- 历史痕迹（第 02/18 轮）：只读取证，永不删除。

## 6. 三阶段开发计划（第 40 轮）

1. **阶段一 · 核心查杀**：rules 内嵌（§3 全部）、进程/文件/注册表/任务/Run 检测、5 级评分基础版、确认交互、事务清理+锁定处理+复扫、TXT/JSON 报告、x64 构建先行。
2. **阶段二 · 深度检测**：完整静态引擎、压缩包/安装器容器、服务账户 profile、历史痕迹引擎、网络历史（SRUM/事件日志）、HTML 报告、监控模块、三架构构建。
3. **阶段三 · 复杂场景**：WMI/COM/GPO 等高级持久化、ADS/junction 边界、域缓存 profile、相似性变种检测、Win7/2008R2 兼容打磨、基础功能测试全量。

## 7. 开放项（不阻塞开发）

- 投放器内攻击者 Repocket 邮箱/API Key 的 XOR 密钥未还原（溯源归因用，可选后续逆向）。