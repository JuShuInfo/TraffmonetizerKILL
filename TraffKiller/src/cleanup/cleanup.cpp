#include "cleanup/cleanup.h"
#include "utils/util.h"
#include "platform/platform.h"
#include <taskschd.h>
#include <netfw.h>
#include <comdef.h>
#include <objbase.h>
#include <RestartManager.h>
#include <algorithm>
#include <set>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace tk {

static HKEY RootFromName(const std::wstring& n) {
    if (EqualsI(n, L"HKLM")) return HKEY_LOCAL_MACHINE;
    if (EqualsI(n, L"HKU")) return HKEY_USERS;
    if (EqualsI(n, L"HKCU")) return HKEY_CURRENT_USER;
    return nullptr;
}

static std::wstring RegReadValue(HKEY root, const std::wstring& key, const std::wstring& value) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) return {};
    DWORD type = 0, cb = 0;
    RegQueryValueExW(h, value.c_str(), nullptr, &type, nullptr, &cb);
    std::wstring out;
    if (cb && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        std::wstring buf(cb / 2 + 2, L'\0');
        DWORD cb2 = (DWORD)(buf.size() * 2);
        if (RegQueryValueExW(h, value.c_str(), nullptr, nullptr, (BYTE*)buf.data(), &cb2) == ERROR_SUCCESS)
            out = buf.c_str();
    }
    RegCloseKey(h);
    return out;
}

static void BackupFindings(ScanResult& r, const std::wstring& dir, CleanupOutcome& out) {
    EnsureDir(dir);
    std::wstring regText, svcText, defText, manifest;
    int taskCopies = 0;
    for (auto& f : r.findings) {
        if (!f.checked) continue;
        manifest += L"[" + std::wstring(LevelName(f.level)) + L"] " + f.title + L" @ " + f.location + L"\r\n";
        if (f.action == ActionKind::DeleteRegValue || f.action == ActionKind::DeleteDefenderExclusion) {
            HKEY root = RootFromName(f.regRoot);
            std::wstring data = root ? RegReadValue(root, f.regKey, f.regValue) : L"";
            regText += f.regRoot + L"\\" + f.regKey + L"\r\n  \"" + f.regValue + L"\" = \"" + data + L"\"\r\n";
            if (f.action == ActionKind::DeleteDefenderExclusion) defText += f.regKey + L" :: " + f.regValue + L"\r\n";
        } else if (f.action == ActionKind::DeleteRegKey) {
            regText += f.regRoot + L"\\" + f.regKey + L"  (整键删除)\r\n";
            HKEY root = RootFromName(f.regRoot);
            HKEY h = nullptr;
            if (root && RegOpenKeyExW(root, f.regKey.c_str(), 0, KEY_READ, &h) == ERROR_SUCCESS) {
                for (DWORD i = 0;; ++i) {
                    wchar_t vn[512];
                    DWORD vnLen = 512;
                    if (RegEnumValueW(h, i, vn, &vnLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    regText += L"  \"" + std::wstring(vn) + L"\" = \"" + RegReadValue(root, f.regKey, vn) + L"\"\r\n";
                }
                RegCloseKey(h);
            }
        } else if (f.action == ActionKind::DeleteTask) {
            std::wstring src = platform::WindowsDir() + L"\\System32\\Tasks" + f.taskPath;
            std::wstring dst = dir + L"\\task_" + ReplaceAll(f.taskPath.substr(1), L"\\", L"_") + L".xml";
            if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) ++taskCopies;
            else out.lines.push_back(L"备份失败(任务XML): " + src + L" " + LastErrorText(GetLastError()));
        } else if (f.action == ActionKind::DeleteService) {
            HKEY h = nullptr;
            std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + f.serviceName;
            svcText += key + L"\r\n";
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ, &h) == ERROR_SUCCESS) {
                for (auto vn : { L"ImagePath", L"Start", L"Type", L"ObjectName", L"DisplayName" }) {
                    std::wstring v = RegReadValue(HKEY_LOCAL_MACHINE, key, vn);
                    if (!v.empty()) svcText += L"  " + std::wstring(vn) + L" = " + v + L"\r\n";
                }
                RegCloseKey(h);
            }
        }
    }
    auto writeText = [&](const wchar_t* name, const std::wstring& content) {
        if (content.empty()) return;
        std::wstring p = dir + L"\\" + name;
        HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { out.lines.push_back(L"备份写入失败: " + p); return; }
        std::string u8 = WideToUtf8(content);
        DWORD wr = 0;
        WriteFile(h, u8.data(), (DWORD)u8.size(), &wr, nullptr);
        CloseHandle(h);
    };
    writeText(L"registry_backup.txt", regText);
    writeText(L"services_backup.txt", svcText);
    writeText(L"defender_exclusions_backup.txt", defText);
    writeText(L"manifest.txt", manifest);
    out.lines.push_back(L"系统配置备份完成: " + dir + L" (任务XML副本 " + std::to_wstring(taskCopies) + L" 个)");
}

struct FirewallGuard {
    INetFwPolicy2* policy = nullptr;
    std::vector<std::wstring> names;
    bool ok = false;

    bool Init() {
        HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                      __uuidof(INetFwPolicy2), (void**)&policy);
        return SUCCEEDED(hr);
    }
    void AddBlock(const std::wstring& name, const std::wstring& program,
                  const std::wstring& remotePorts, const std::wstring& remoteIp) {
        if (!policy) return;
        INetFwRules* rules = nullptr;
        if (FAILED(policy->get_Rules(&rules))) return;
        INetFwRule* rule = nullptr;
        if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                                       __uuidof(INetFwRule), (void**)&rule))) {
            rule->put_Name(_bstr_t(name.c_str()));
            rule->put_Description(_bstr_t(L"TraffKiller temporary cleanup block (auto-removed)"));
            rule->put_Direction(NET_FW_RULE_DIR_OUT);
            rule->put_Action(NET_FW_ACTION_BLOCK);
            rule->put_Enabled(VARIANT_TRUE);
            rule->put_Profiles(NET_FW_PROFILE2_ALL);
            if (!program.empty()) rule->put_ApplicationName(_bstr_t(program.c_str()));
            if (!remotePorts.empty()) {
                rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP);
                rule->put_RemotePorts(_bstr_t(remotePorts.c_str()));
            }
            if (!remoteIp.empty()) rule->put_RemoteAddresses(_bstr_t(remoteIp.c_str()));
            if (SUCCEEDED(rules->Add(rule))) names.push_back(name);
            rule->Release();
        }
        rules->Release();
    }
    void RemoveAll() {
        if (!policy) return;
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules))) {
            for (auto& n : names) rules->Remove(_bstr_t(n.c_str()));
            rules->Release();
        }
        names.clear();
    }
    ~FirewallGuard() {
        RemoveAll();
        if (policy) policy->Release();
    }
};

static bool KillPid(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!h) return false;
    BOOL ok = TerminateProcess(h, 1);
    if (ok) WaitForSingleObject(h, 5000);
    CloseHandle(h);
    return ok != FALSE;
}

static bool DeleteTaskByCom(const std::wstring& taskPath) {
    ITaskService* svc = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                  __uuidof(ITaskService), (void**)&svc);
    if (FAILED(hr)) return false;
    bool ok = false;
    hr = svc->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
    if (SUCCEEDED(hr)) {
        size_t p = taskPath.find_last_of(L'\\');
        std::wstring folder = taskPath.substr(0, p + 1);
        std::wstring name = taskPath.substr(p + 1);
        if (folder.empty()) folder = L"\\";
        ITaskFolder* tf = nullptr;
        if (SUCCEEDED(svc->GetFolder(_bstr_t(folder.c_str()), &tf))) {
            ok = SUCCEEDED(tf->DeleteTask(_bstr_t(name.c_str()), 0));
            tf->Release();
        }
    }
    svc->Release();
    return ok;
}

static bool DeleteServiceByName(const std::wstring& name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 10; ++i) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(300);
        }
        ok = DeleteService(svc) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static bool TryRestartManagerDelete(const std::wstring& path) {
    DWORD session = 0;
    wchar_t key[CCH_RM_SESSION_KEY + 1]{};
    if (RmStartSession(&session, 0, key) != ERROR_SUCCESS) return false;
    bool ok = false;
    LPCWSTR files[1] = { path.c_str() };
    if (RmRegisterResources(session, 1, files, 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT needed = 0, count = 0;
        DWORD reboot = 0;
        RmGetList(session, &needed, &count, nullptr, &reboot);
        if (needed > 0) {
            std::vector<RM_PROCESS_INFO> infos(needed);
            UINT n2 = needed;
            if (RmGetList(session, &needed, &n2, infos.data(), &reboot) == ERROR_SUCCESS) {
                if (RmShutdown(session, RmForceShutdown, nullptr) == ERROR_SUCCESS)
                    ok = DeleteFileW(path.c_str()) != FALSE;
            }
        }
    }
    RmEndSession(session);
    return ok;
}

// 0=deleted 1=pending reboot 2=failed
static int DeleteFileTiered(const std::wstring& path) {
    if (DeleteFileW(path.c_str())) return 0;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) return 0;
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
        if (TryRestartManagerDelete(path)) return 0;
    }
    if (err == ERROR_ACCESS_DENIED) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(path.c_str())) return 0;
    }
    if (MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) return 1;
    return 2;
}

static int DeleteTreeTiered(const std::wstring& dir, std::vector<std::wstring>& failures) {
    int worst = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring full = dir + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                if (!RemoveDirectoryW(full.c_str())) failures.push_back(full);
                continue;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                worst = std::max(worst, DeleteTreeTiered(full, failures));
            } else {
                int rc = DeleteFileTiered(full);
                worst = std::max(worst, rc);
                if (rc == 2) failures.push_back(full);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (RemoveDirectoryW(dir.c_str())) return worst;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) return worst;
    if (MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) return std::max(worst, 1);
    failures.push_back(dir);
    return 2;
}

CleanupOutcome RunCleanup(ScanResult& r, ProgressFn progress) {
    CleanupOutcome out;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    platform::EnableAllNeededPrivileges();

    out.backupDir = platform::DataRoot() + L"\\backup_" + NowStamp();
    progress(L"备份系统配置...");
    BackupFindings(r, out.backupDir, out);

    progress(L"部署临时网络阻断...");
    FirewallGuard fw;
    if (fw.Init()) {
        std::set<std::wstring> programs;
        for (auto& f : r.findings) {
            if (!f.checked) continue;
            if ((f.action == ActionKind::KillProcess || f.action == ActionKind::DeleteFile) &&
                !f.filePath.empty() && EndsWithI(f.filePath, L".exe"))
                programs.insert(f.filePath);
        }
        int i = 0;
        for (auto& p : programs)
            fw.AddBlock(L"TK_TempBlock_P" + std::to_wstring(i++), p, L"", L"");
        fw.AddBlock(L"TK_TempBlock_Port769", L"", L"769", L"");
        fw.AddBlock(L"TK_TempBlock_C2IP", L"", L"", L"3.35.171.58");
        out.lines.push_back(L"临时防火墙阻断规则 " + std::to_wstring(fw.names.size()) + L" 条（清理结束自动移除）");
    } else {
        out.lines.push_back(L"警告: 防火墙 COM 初始化失败，未部署临时阻断（不改动 hosts/DNS/路由）");
        out.networkRestored = true;
    }

    auto doFindings = [&](ActionKind kind, const wchar_t* label) {
        progress(label);
        for (auto& f : r.findings) {
            if (!f.checked || f.action != kind) continue;
            bool ok = false;
            DWORD err = 0;
            switch (kind) {
            case ActionKind::DeleteTask:
                ok = DeleteTaskByCom(f.taskPath);
                if (!ok) err = GetLastError();
                break;
            case ActionKind::DeleteRegValue:
            case ActionKind::DeleteDefenderExclusion: {
                HKEY root = RootFromName(f.regRoot);
                HKEY h = nullptr;
                LONG lr = root ? RegOpenKeyExW(root, f.regKey.c_str(), 0, KEY_SET_VALUE, &h) : ERROR_INVALID_HANDLE;
                if (lr == ERROR_SUCCESS) {
                    lr = RegDeleteValueW(h, f.regValue.c_str());
                    ok = (lr == ERROR_SUCCESS || lr == ERROR_FILE_NOT_FOUND);
                    err = lr;
                    RegCloseKey(h);
                } else err = lr;
                break;
            }
            case ActionKind::DeleteRegKey: {
                HKEY root = RootFromName(f.regRoot);
                LONG lr = root ? RegDeleteTreeW(root, f.regKey.c_str()) : ERROR_INVALID_HANDLE;
                ok = (lr == ERROR_SUCCESS || lr == ERROR_FILE_NOT_FOUND);
                err = lr;
                break;
            }
            case ActionKind::DeleteService:
                ok = DeleteServiceByName(f.serviceName);
                if (!ok) err = GetLastError();
                break;
            case ActionKind::KillProcess:
                ok = KillPid(f.pid);
                if (!ok) err = GetLastError();
                break;
            case ActionKind::DeleteFile: {
                int rc = DeleteFileTiered(f.filePath);
                ok = rc == 0;
                if (rc == 1) { f.cleanupStatus = L"等待重启删除"; ++out.pendingReboot; }
                else if (rc == 2) { f.cleanupStatus = L"删除失败/需人工"; ++out.failed; }
                else { f.cleanupStatus = L"已删除"; ++out.deleted; }
                out.lines.push_back(f.cleanupStatus + L": " + f.filePath);
                continue;
            }
            case ActionKind::DeleteDir: {
                std::vector<std::wstring> failures;
                int rc = DeleteTreeTiered(f.filePath, failures);
                ok = rc == 0;
                if (rc == 1) { f.cleanupStatus = L"等待重启删除"; ++out.pendingReboot; }
                else if (rc == 2) { f.cleanupStatus = L"删除失败/需人工"; ++out.failed; }
                else { f.cleanupStatus = L"已删除"; ++out.deleted; }
                for (auto& fp : failures) out.lines.push_back(L"  残留: " + fp);
                out.lines.push_back(f.cleanupStatus + L": " + f.filePath);
                continue;
            }
            default: continue;
            }
            if (ok) {
                f.cleanupStatus = kind == ActionKind::KillProcess ? L"已结束" : L"已删除";
                ++out.deleted;
            } else {
                f.cleanupStatus = L"失败: " + LastErrorText(err);
                ++out.failed;
            }
            out.lines.push_back(f.cleanupStatus + L": " + f.title);
        }
    };

    // watchdog/guardian persistence first, then processes, then files
    doFindings(ActionKind::DeleteTask, L"删除计划任务(含看门狗)...");
    doFindings(ActionKind::DeleteRegValue, L"删除自启注册表值...");
    doFindings(ActionKind::DeleteRegKey, L"删除卸载注册表键...");
    doFindings(ActionKind::DeleteService, L"删除服务...");

    progress(L"结束目标进程(先守护后客户端)...");
    std::vector<Finding*> kills;
    for (auto& f : r.findings)
        if (f.checked && f.action == ActionKind::KillProcess) kills.push_back(&f);
    std::stable_sort(kills.begin(), kills.end(), [](Finding* a, Finding* b) {
        bool ga = ContainsI(a->filePath, L"networkhelper");
        bool gb = ContainsI(b->filePath, L"networkhelper");
        return ga > gb;
    });
    for (auto* f : kills) {
        bool ok = KillPid(f->pid);
        f->cleanupStatus = ok ? L"已结束" : L"结束失败: " + LastErrorText(GetLastError());
        if (ok) ++out.deleted; else ++out.failed;
        out.lines.push_back(f->cleanupStatus + L": PID " + std::to_wstring(f->pid) + L" " + f->filePath);
    }

    doFindings(ActionKind::DeleteFile, L"删除目标文件...");
    doFindings(ActionKind::DeleteDir, L"删除目标目录...");
    doFindings(ActionKind::DeleteDefenderExclusion, L"清理 Defender 排除项...");

    progress(L"移除临时网络阻断...");
    fw.RemoveAll();
    out.lines.push_back(L"临时防火墙规则已全部移除，网络恢复");

    CoUninitialize();
    return out;
}

} // namespace tk