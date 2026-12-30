#include "detection/persistence.h"
#include "rules/rules.h"
#include "utils/util.h"
#include "platform/platform.h"
#include <algorithm>

namespace tk::detection {

static std::wstring ReadTaskXml(const std::wstring& path) {
    std::vector<uint8_t> bytes;
    if (!ReadFileBytes(path, bytes, 4 << 20)) return {};
    if (bytes.size() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        return std::wstring((wchar_t*)(bytes.data() + 2), (bytes.size() - 2) / 2);
    return Utf8ToWide(std::string((char*)bytes.data(), bytes.size()));
}

static std::vector<std::wstring> ExtractTags(const std::wstring& xml, const std::wstring& tag) {
    std::vector<std::wstring> out;
    std::wstring open = L"<" + tag + L">", close = L"</" + tag + L">";
    size_t pos = 0;
    while ((pos = xml.find(open, pos)) != std::wstring::npos) {
        size_t vs = pos + open.size();
        size_t ve = xml.find(close, vs);
        if (ve == std::wstring::npos) break;
        out.push_back(Trim(xml.substr(vs, ve - vs)));
        pos = ve + close.size();
    }
    return out;
}

static void WalkTaskDir(ScanResult& r, const std::wstring& root, const std::wstring& rel) {
    std::wstring dir = rel.empty() ? root : root + L"\\" + rel;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (!rel.empty()) r.Err(L"计划任务", L"无法枚举 " + dir + L": " + LastErrorText(GetLastError()));
        return;
    }
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring childRel = rel.empty() ? name : rel + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                WalkTaskDir(r, root, childRel);
            continue;
        }
        std::wstring full = root + L"\\" + childRel;
        std::wstring xml = ReadTaskXml(full);
        if (xml.empty()) { r.Err(L"计划任务", L"无法读取任务文件 " + full); continue; }

        auto cmds = ExtractTags(xml, L"Command");
        auto args = ExtractTags(xml, L"Arguments");
        auto userIds = ExtractTags(xml, L"UserId");
        std::wstring actionText = Join(cmds, L" | ");
        if (!args.empty()) actionText += L"  参数: " + Join(args, L" | ");

        bool nameHit = false;
        for (auto& n : rules::TaskNames()) if (EqualsI(name, n) || EqualsI(childRel, n)) nameHit = true;
        bool pathHit = ContainsI(actionText, L"traffmonetizer") || ContainsI(actionText, L"\\sysservices") ||
                       ContainsI(actionText, L"networkhelper") || ContainsI(actionText, L"repocket");
        bool hiddenPs = ContainsI(actionText, L"-WindowStyle Hidden") &&
                        ContainsI(actionText, L"Get-Process") && ContainsI(actionText, L"Start-Process");
        bool programDataRef = ContainsI(actionText, platform::ProgramDataDir());
        if (!nameHit && !pathHit && !(hiddenPs && programDataRef)) continue;

        std::wstring exePath = cmds.empty() ? L"" : ExtractQuotedPath(cmds[0]);
        std::wstring hash, label;
        bool known = !exePath.empty() && FileExists(exePath) && Sha256File(exePath, hash) && rules::IsKnownHash(hash, label);
        Level lv;
        if (known || (nameHit && pathHit)) lv = Level::Confirmed;
        else if (nameHit || pathHit || (hiddenPs && programDataRef)) lv = Level::HighSuspicion;
        else lv = Level::Related;

        std::wstring taskPath = L"\\" + childRel;
        auto& f = r.Add(Category::Task, lv, ActionKind::DeleteTask, L"计划任务: " + taskPath, full);
        f.taskPath = taskPath;
        f.filePath = exePath;
        f.evidence.push_back(L"动作: " + RedactTokens(actionText));
        for (auto& u : userIds) f.evidence.push_back(L"运行身份: " + u);
        if (xml.find(L"<BootTrigger") != std::wstring::npos) f.evidence.push_back(L"触发器: 开机启动");
        size_t rp = xml.find(L"<Interval>");
        if (rp != std::wstring::npos) {
            size_t re = xml.find(L"</Interval>", rp);
            if (re != std::wstring::npos) f.evidence.push_back(L"重复间隔: " + xml.substr(rp + 10, re - rp - 10));
        }
        if (xml.find(L"HighestAvailable") != std::wstring::npos) f.evidence.push_back(L"运行级别: 最高权限");
        if (hiddenPs) f.evidence.push_back(L"模式命中: 隐藏 PowerShell 进程拉活（看门狗）");
        if (!hash.empty()) f.evidence.push_back(L"动作程序 SHA256: " + hash);
        if (known) f.evidence.push_back(L"哈希命中规则: " + label);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void ScanTasks(ScanResult& r) {
    std::wstring root = platform::WindowsDir() + L"\\System32\\Tasks";
    if (!DirExists(root)) { r.Err(L"计划任务", L"任务目录不存在: " + root); return; }
    WalkTaskDir(r, root, L"");
}

void ScanServices(ScanResult& r) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &h) != ERROR_SUCCESS) {
        r.Err(L"服务", L"无法打开服务注册表键");
        return;
    }
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD nameLen = 512;
        if (RegEnumKeyExW(h, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY sub = nullptr;
        if (RegOpenKeyExW(h, name, 0, KEY_READ, &sub) != ERROR_SUCCESS) continue;
        wchar_t img[2048];
        DWORD cb = sizeof(img), type = 0;
        std::wstring image;
        if (RegQueryValueExW(sub, L"ImagePath", nullptr, &type, (BYTE*)img, &cb) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ))
            image = img;
        DWORD start = 0;
        cb = sizeof(start);
        RegQueryValueExW(sub, L"Start", nullptr, nullptr, (BYTE*)&start, &cb);
        RegCloseKey(sub);
        if (image.empty()) continue;
        std::wstring exePath = ExtractQuotedPath(image);
        bool hit = ContainsI(image, L"traffmonetizer") || ContainsI(image, L"\\sysservices") ||
                   ContainsI(image, L"networkhelper") || ContainsI(name, L"traffmonetizer");
        if (!hit) continue;
        std::wstring hash, label;
        bool known = FileExists(exePath) && Sha256File(exePath, hash) && rules::IsKnownHash(hash, label);
        auto& f = r.Add(Category::Service, known ? Level::Confirmed : Level::HighSuspicion,
                        ActionKind::DeleteService, L"服务: " + std::wstring(name), image);
        f.serviceName = name;
        f.filePath = exePath;
        f.evidence.push_back(L"ImagePath: " + image);
        f.evidence.push_back(L"启动类型: " + std::to_wstring(start) + L" (2=自动 3=手动 4=禁用)");
        if (!hash.empty()) f.evidence.push_back(L"SHA256: " + hash);
        if (known) f.evidence.push_back(L"哈希命中规则: " + label);
    }
    RegCloseKey(h);
}

} // namespace tk::detection