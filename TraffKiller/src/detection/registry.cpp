#include "detection/registry.h"
#include "rules/rules.h"
#include "utils/util.h"
#include <map>

namespace tk::detection {

struct RegValue { std::wstring name; std::wstring data; DWORD type = 0; };

static bool ReadValues(HKEY h, std::vector<RegValue>& out) {
    for (DWORD i = 0;; ++i) {
        wchar_t name[1024];
        DWORD nameLen = 1024, type = 0, cb = 0;
        LONG r = RegEnumValueW(h, i, name, &nameLen, nullptr, &type, nullptr, &cb);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        RegValue v;
        v.name = name;
        v.type = type;
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            std::wstring buf(cb / sizeof(wchar_t) + 2, L'\0');
            DWORD cb2 = (DWORD)(buf.size() * sizeof(wchar_t));
            if (RegQueryValueExW(h, name, nullptr, nullptr, (BYTE*)buf.data(), &cb2) == ERROR_SUCCESS)
                v.data = buf.c_str();
        }
        out.push_back(v);
    }
    return true;
}

static void CheckRunKey(ScanResult& r, HKEY root, const std::wstring& rootName,
                        const std::wstring& key, const std::wstring& scope) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    std::vector<RegValue> vals;
    ReadValues(h, vals);
    RegCloseKey(h);
    for (auto& v : vals) {
        if (v.data.empty()) continue;
        std::wstring exePath = ExtractQuotedPath(v.data);
        bool nameHit = false;
        for (auto& n : rules::RunValueNames()) if (EqualsI(v.name, n)) nameHit = true;
        bool pathHit = ContainsI(exePath, L"\\traffmonetizer") || ContainsI(exePath, L"\\sysservices\\") ||
                       ContainsI(exePath, L"\\repocket");
        bool programDataPattern = StartsWithI(exePath, platform::ProgramDataDir()) && EndsWithI(exePath, L".exe");
        if (!nameHit && !pathHit && !programDataPattern) continue;

        Level lv = Level::Weak;
        std::wstring hash, label;
        bool known = FileExists(exePath) && Sha256File(exePath, hash) && rules::IsKnownHash(hash, label);
        std::wstring sig = FileExists(exePath) ? SignatureInfo(exePath) : L"Missing";
        if (known || (nameHit && pathHit)) lv = Level::Confirmed;
        else if (nameHit || pathHit) lv = Level::HighSuspicion;
        else if (programDataPattern && (sig == L"NotSigned" || sig == L"Missing")) lv = Level::HighSuspicion;
        else continue;

        auto& f = r.Add(Category::Registry, lv, ActionKind::DeleteRegValue,
                        L"自启项 [" + scope + L"] " + (v.name.empty() ? L"(默认)" : v.name), key);
        f.regRoot = rootName;
        f.regKey = key;
        f.regValue = v.name;
        f.filePath = exePath;
        f.evidence.push_back(L"值数据: " + v.data);
        if (!hash.empty()) f.evidence.push_back(L"目标 SHA256: " + hash);
        if (known) f.evidence.push_back(L"哈希命中规则: " + label);
        f.evidence.push_back(L"目标签名状态: " + sig);
        if (programDataPattern && !nameHit && !pathHit)
            f.evidence.push_back(L"模式命中: ProgramData 下无签名/缺失可执行文件被设为自启（伪装自启模式）");
    }
}

static void CheckUninstallKey(ScanResult& r, HKEY root, const std::wstring& rootName,
                              const std::wstring& base, const std::wstring& scope) {
    std::wstring key = base + L"\\" + rules::kUninstallGuid;
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    std::vector<RegValue> vals;
    ReadValues(h, vals);
    RegCloseKey(h);
    std::wstring installLoc;
    for (auto& v : vals) if (EqualsI(v.name, L"InstallLocation")) installLoc = v.data;
    bool filesAlive = !installLoc.empty() && DirExists(installLoc);
    auto& f = r.Add(Category::Registry, filesAlive ? Level::Confirmed : Level::History,
                    ActionKind::DeleteRegKey, L"卸载注册表键 TraffMonetizer [" + scope + L"]", key);
    f.regRoot = rootName;
    f.regKey = key;
    for (auto& v : vals)
        if (EqualsI(v.name, L"DisplayName") || EqualsI(v.name, L"InstallLocation") || EqualsI(v.name, L"UninstallString"))
            f.evidence.push_back(v.name + L" = " + v.data);
    if (!filesAlive) f.evidence.push_back(L"安装目录已不存在，属历史残留键");
}

static void CheckDefenderExclusions(ScanResult& r) {
    const wchar_t* keys[] = {
        L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths"
    };
    for (auto key : keys) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        std::vector<RegValue> vals;
        ReadValues(h, vals);
        RegCloseKey(h);
        for (auto& v : vals) {
            std::wstring p = v.name;
            bool hit = ContainsI(p, L"traffmonetizer") || ContainsI(p, L"\\sysservices") ||
                       ContainsI(p, L"\\repocket") || ContainsI(p, L"networkhelper");
            if (!hit) continue;
            auto& f = r.Add(Category::Defender, Level::Related, ActionKind::DeleteDefenderExclusion,
                            L"Defender 排除项: " + p, key);
            f.regRoot = L"HKLM";
            f.regKey = key;
            f.regValue = v.name;
            f.filePath = p;
            f.evidence.push_back(L"排除路径与目标目录特征重合（待与已确认目标关联后升级）");
        }
    }
}

void ScanRegistry(ScanResult& r, const std::vector<UserProfile>& profiles,
                  std::vector<std::wstring>& loadedHives) {
    const std::wstring runSuffix = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const std::wstring runOnceSuffix = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
    const std::wstring polSuffix = L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run";
    const std::wstring uninstallBase = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

    CheckRunKey(r, HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKLM");
    CheckRunKey(r, HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM RunOnce");
    CheckRunKey(r, HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKLM WOW64");
    CheckRunKey(r, HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", L"HKLM Policies");
    CheckUninstallKey(r, HKEY_LOCAL_MACHINE, L"HKLM", uninstallBase, L"HKLM");
    CheckUninstallKey(r, HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", L"HKLM WOW64");
    CheckDefenderExclusions(r);

    for (auto& up : profiles) {
        if (up.serviceAccount) continue;
        HKEY hU = nullptr;
        std::wstring sidKey = up.sid;
        bool loaded = false;
        if (RegOpenKeyExW(HKEY_USERS, sidKey.c_str(), 0, KEY_READ, &hU) != ERROR_SUCCESS) {
            std::wstring hiveFile = up.profilePath + L"\\NTUSER.DAT";
            if (!FileExists(hiveFile)) continue;
            std::wstring mount = L"TK_" + up.sid;
            LONG lr = RegLoadKeyW(HKEY_USERS, mount.c_str(), hiveFile.c_str());
            if (lr != ERROR_SUCCESS) {
                r.Err(L"注册表", L"加载用户 hive 失败 " + hiveFile + L": " + LastErrorText(lr));
                continue;
            }
            loaded = true;
            sidKey = mount;
            loadedHives.push_back(mount);
            if (RegOpenKeyExW(HKEY_USERS, sidKey.c_str(), 0, KEY_READ, &hU) != ERROR_SUCCESS) continue;
        }
        RegCloseKey(hU);
        std::wstring scope = up.name + (loaded ? L"(离线加载)" : L"");
        std::wstring rootName = L"HKU";
        CheckRunKey(r, HKEY_USERS, rootName, sidKey + runSuffix, scope);
        CheckRunKey(r, HKEY_USERS, rootName, sidKey + runOnceSuffix, scope + L" RunOnce");
        CheckRunKey(r, HKEY_USERS, rootName, sidKey + polSuffix, scope + L" Policies");
        CheckUninstallKey(r, HKEY_USERS, rootName, sidKey + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", scope);
    }
}

void UnloadHives(const std::vector<std::wstring>& loadedHives) {
    for (auto& k : loadedHives) RegUnLoadKeyW(HKEY_USERS, k.c_str());
}

} // namespace tk::detection