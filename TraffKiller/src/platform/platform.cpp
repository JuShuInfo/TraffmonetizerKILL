#include "platform/platform.h"
#include "utils/util.h"
#include <userenv.h>
#include <sddl.h>

#pragma comment(lib, "userenv.lib")

namespace tk::platform {

bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

void EnableAllNeededPrivileges() {
    EnablePrivilege(SE_DEBUG_NAME);
    EnablePrivilege(SE_BACKUP_NAME);
    EnablePrivilege(SE_RESTORE_NAME);
    EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    EnablePrivilege(SE_SHUTDOWN_NAME);
}

std::wstring WindowsDir() {
    wchar_t buf[MAX_PATH];
    UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
    return std::wstring(buf, n);
}

std::wstring System32Dir() {
    wchar_t buf[MAX_PATH];
    UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    return std::wstring(buf, n);
}

std::wstring ProgramDataDir() {
    std::wstring v = GetEnv(L"ProgramData");
    return v.empty() ? L"C:\\ProgramData" : v;
}

std::vector<std::wstring> LocalDrives() {
    std::vector<std::wstring> out;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        wchar_t root[] = { (wchar_t)(L'A' + i), L':', L'\\', 0 };
        UINT t = GetDriveTypeW(root);
        if (t == DRIVE_FIXED || t == DRIVE_REMOVABLE) out.push_back(std::wstring(root, 2));
    }
    return out;
}

static std::wstring ExpandEnv(const std::wstring& s) {
    wchar_t buf[32768];
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), buf, 32768);
    if (n == 0 || n > 32768) return s;
    return std::wstring(buf, n - 1);
}

std::vector<UserProfile> AllProfiles() {
    std::vector<UserProfile> out;
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                      0, KEY_READ, &h) == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t sid[256];
            DWORD sidLen = 256;
            LONG r = RegEnumKeyExW(h, i, sid, &sidLen, nullptr, nullptr, nullptr, nullptr);
            if (r != ERROR_SUCCESS) break;
            HKEY sub = nullptr;
            if (RegOpenKeyExW(h, sid, 0, KEY_READ, &sub) != ERROR_SUCCESS) continue;
            wchar_t path[1024];
            DWORD cb = sizeof(path), type = 0;
            if (RegQueryValueExW(sub, L"ProfileImagePath", nullptr, &type, (BYTE*)path, &cb) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                UserProfile up;
                up.sid = sid;
                up.profilePath = ExpandEnv(path);
                up.name = up.profilePath.substr(up.profilePath.find_last_of(L'\\') + 1);
                out.push_back(up);
            }
            RegCloseKey(sub);
        }
        RegCloseKey(h);
    }
    auto addService = [&](const std::wstring& base, const std::wstring& name) {
        UserProfile up;
        up.profilePath = base;
        up.name = name;
        up.serviceAccount = true;
        up.sid = name;
        for (auto& e : out) if (EqualsI(e.profilePath, base)) return;
        out.push_back(up);
    };
    std::wstring win = WindowsDir();
    addService(win + L"\\System32\\config\\systemprofile", L"SYSTEM");
    addService(win + L"\\SysWOW64\\config\\systemprofile", L"SYSTEM(WOW64)");
    addService(win + L"\\ServiceProfiles\\LocalService", L"LocalService");
    addService(win + L"\\ServiceProfiles\\NetworkService", L"NetworkService");
    return out;
}

bool IsWow64() {
    BOOL wow = FALSE;
    return IsWow64Process(GetCurrentProcess(), &wow) && wow;
}

std::wstring OsVersionString() {
    HKEY h = nullptr;
    std::wstring out = L"Windows";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &h) == ERROR_SUCCESS) {
        wchar_t buf[256];
        DWORD cb = sizeof(buf), type = 0;
        if (RegQueryValueExW(h, L"ProductName", nullptr, &type, (BYTE*)buf, &cb) == ERROR_SUCCESS) out = buf;
        cb = sizeof(buf);
        if (RegQueryValueExW(h, L"DisplayVersion", nullptr, &type, (BYTE*)buf, &cb) == ERROR_SUCCESS) out += L" " + std::wstring(buf);
        cb = sizeof(buf);
        if (RegQueryValueExW(h, L"CurrentBuildNumber", nullptr, &type, (BYTE*)buf, &cb) == ERROR_SUCCESS) out += L" (build " + std::wstring(buf) + L")";
        RegCloseKey(h);
    }
    return out;
}

std::wstring DataRoot() {
    std::wstring root = ProgramDataDir() + L"\\TraffKiller";
    EnsureDir(root);
    return root;
}

} // namespace tk::platform