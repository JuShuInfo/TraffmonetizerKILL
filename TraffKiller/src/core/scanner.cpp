#include "core/scanner.h"
#include "detection/process.h"
#include "detection/file.h"
#include "detection/registry.h"
#include "detection/persistence.h"
#include "detection/network.h"
#include "scoring/scoring.h"
#include "platform/platform.h"
#include "utils/util.h"

namespace tk {

const wchar_t* ModeName(ScanMode m) {
    switch (m) {
    case ScanMode::Quick: return L"快速";
    case ScanMode::Full: return L"完整";
    default: return L"深度";
    }
}

std::unique_ptr<ScanResult> RunScan(ScanMode mode, ProgressFn progress) {
    auto r = std::make_unique<ScanResult>();
    r->mode = mode;
    r->startedAt = NowStamp();
    DWORD t0 = GetTickCount();
    platform::EnableAllNeededPrivileges();

    auto stage = [&](const wchar_t* name, const std::function<void()>& fn) {
        progress(std::wstring(L"阶段: ") + name);
        try { fn(); }
        catch (const std::exception& e) { r->Err(name, Utf8ToWide(e.what())); }
        catch (...) { r->Err(name, L"未知异常"); }
    };

    std::vector<ProcInfo> procs;
    std::vector<DWORD> targetPids;
    std::vector<std::wstring> targetPaths;

    stage(L"1/6 进程与父子链", [&]() {
        procs = detection::EnumProcesses();
        detection::ScanProcesses(*r, procs, targetPids, targetPaths);
    });

    stage(L"2/6 持久化(注册表/任务/服务)", [&]() {
        auto profiles = platform::AllProfiles();
        detection::ScanRegistry(*r, profiles, r->loadedHives);
        detection::ScanTasks(*r);
        detection::ScanServices(*r);
    });

    bool dropperConfirmed = false;
    stage(L"3/6 文件系统", [&]() {
        auto profiles = platform::AllProfiles();
        detection::ScanFiles(*r, mode, profiles, dropperConfirmed);
    });

    stage(L"4/6 当前网络连接", [&]() {
        detection::ScanNetwork(*r, targetPids);
    });

    stage(L"5/6 深度静态/压缩包/历史痕迹", [&]() {
        r->notCovered.push_back(L"深度静态引擎(PE/.NET 元数据/字符串/资源/相似性) —— 阶段二交付");
        r->notCovered.push_back(L"压缩包/安装器容器检测(ZIP/MSI/NSIS/Inno/XOR 载荷等) —— 阶段二交付");
        r->notCovered.push_back(L"历史痕迹引擎(Prefetch/Amcache/ShimCache/USN 等，只读取证) —— 阶段二交付");
        r->notCovered.push_back(L"网络历史(DNS 缓存/SRUM/事件日志/防火墙日志) —— 阶段二交付");
        r->notCovered.push_back(L"高级持久化(WMI 订阅/COM/IFEO/GPO/Active Setup) —— 阶段三交付");
        r->notCovered.push_back(L"ADS/junction 边界与域缓存 profile 打磨 —— 阶段三交付");
        r->notCovered.push_back(L"清理后监控模块 —— 阶段二交付");
    });

    stage(L"6/6 关联评分", [&]() {
        scoring::Correlate(*r);
    });

    r->stats.elapsedMs = GetTickCount() - t0;
    progress(L"扫描完成");
    return r;
}

} // namespace tk