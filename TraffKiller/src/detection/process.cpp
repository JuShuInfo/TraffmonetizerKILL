#include "detection/process.h"
#include "rules/rules.h"
#include "utils/util.h"
#include <tlhelp32.h>
#include <map>

namespace tk::detection {

std::vector<ProcInfo> EnumProcesses() {
    std::vector<ProcInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcInfo p;
            p.pid = pe.th32ProcessID;
            p.parent = pe.th32ParentProcessID;
            p.name = pe.szExeFile;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
            if (h) {
                wchar_t buf[32768];
                DWORD n = 32768;
                if (QueryFullProcessImageNameW(h, 0, buf, &n)) p.path.assign(buf, n);
                CloseHandle(h);
            }
            out.push_back(p);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

static bool NameOrPathHit(const ProcInfo& p) {
    std::wstring n = ToLower(p.name), path = ToLower(p.path);
    return n == L"traffmonetizer.exe" || n == L"networkhelper.exe" ||
           path.find(L"\\traffmonetizer\\") != std::wstring::npos ||
           path.find(L"\\sysservices\\") != std::wstring::npos;
}

void ScanProcesses(ScanResult& r, std::vector<ProcInfo>& procs,
                   std::vector<DWORD>& targetPids, std::vector<std::wstring>& targetPaths) {
    std::map<DWORD, ProcInfo*> byPid;
    for (auto& p : procs) byPid[p.pid] = &p;

    for (auto& p : procs) {
        if (!NameOrPathHit(p)) continue;
        std::wstring hash, label;
        bool hashed = !p.path.empty() && Sha256File(p.path, hash);
        bool known = hashed && rules::IsKnownHash(hash, label);
        Level lv = known ? Level::Confirmed : Level::HighSuspicion;
        auto& f = r.Add(Category::Process, lv, ActionKind::KillProcess,
                        L"目标进程: " + p.name + L" (PID " + std::to_wstring(p.pid) + L")", p.path);
        f.pid = p.pid;
        f.filePath = p.path;
        if (hashed) f.evidence.push_back(L"SHA256: " + hash);
        else f.evidence.push_back(L"无法读取镜像哈希: " + LastErrorText(GetLastError()));
        if (known) f.evidence.push_back(L"哈希命中规则: " + label);
        else f.evidence.push_back(L"名称/路径命中但哈希未命中已知样本（可能为变种）");
        auto it = byPid.find(p.parent);
        if (it != byPid.end()) {
            f.evidence.push_back(L"父进程: PID " + std::to_wstring(p.parent) + L" " + it->second->name +
                                 L" (" + it->second->path + L")");
            if (NameOrPathHit(*it->second))
                f.evidence.push_back(L"父进程同属目标链（投放器→客户端守护关系）");
        }
        targetPids.push_back(p.pid);
        if (!p.path.empty()) targetPaths.push_back(p.path);
    }
}

} // namespace tk::detection