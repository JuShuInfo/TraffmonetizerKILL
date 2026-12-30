#include "scoring/scoring.h"
#include "utils/util.h"
#include <set>
#include <map>

namespace tk {

const wchar_t* LevelName(Level l) {
    switch (l) {
    case Level::Confirmed: return L"确认目标";
    case Level::HighSuspicion: return L"高度疑似";
    case Level::Related: return L"可疑关联";
    case Level::History: return L"历史痕迹";
    default: return L"证据不足";
    }
}

const wchar_t* CategoryName(Category c) {
    switch (c) {
    case Category::Process: return L"进程";
    case Category::File: return L"文件";
    case Category::Registry: return L"注册表";
    case Category::Task: return L"计划任务";
    case Category::Service: return L"服务";
    case Category::Network: return L"网络";
    case Category::Defender: return L"Defender";
    default: return L"汇总";
    }
}

namespace scoring {

static bool PathInside(const std::wstring& path, const std::wstring& dir) {
    std::wstring p = ToLower(path), d = ToLower(dir);
    if (!d.empty() && d.back() != L'\\') d += L'\\';
    return StartsWithI(p, d) || EqualsI(path, dir);
}

void Correlate(ScanResult& r) {
    std::vector<std::wstring> confirmedDirs;
    std::set<std::wstring> confirmedFiles;
    for (auto& f : r.findings) {
        if (f.level != Level::Confirmed) continue;
        if (f.category == Category::File && !f.filePath.empty()) {
            confirmedFiles.insert(ToLower(f.filePath));
            if (f.action == ActionKind::DeleteDir) confirmedDirs.push_back(f.filePath);
            else {
                size_t p = f.filePath.find_last_of(L'\\');
                if (p != std::wstring::npos) confirmedDirs.push_back(f.filePath.substr(0, p));
            }
        }
    }

    for (auto& f : r.findings) {
        if (f.action == ActionKind::DeleteDefenderExclusion && f.level == Level::Related) {
            for (auto& d : confirmedDirs) {
                if (PathInside(f.filePath, d) || PathInside(d, f.filePath)) {
                    f.level = Level::Confirmed;
                    f.defaultChecked = true;
                    f.checked = true;
                    f.evidence.push_back(L"关联升级: 排除路径指向已确认目标目录（契约 43：纳入清理）");
                    break;
                }
            }
        }
        if ((f.action == ActionKind::DeleteRegValue || f.action == ActionKind::DeleteTask ||
             f.action == ActionKind::DeleteService) &&
            f.level == Level::HighSuspicion && !f.filePath.empty()) {
            std::wstring lp = ToLower(f.filePath);
            if (confirmedFiles.count(lp)) {
                f.level = Level::Confirmed;
                f.defaultChecked = true;
                f.checked = true;
                f.evidence.push_back(L"关联升级: 持久化动作指向已确认目标文件");
            } else {
                for (auto& d : confirmedDirs) {
                    if (PathInside(f.filePath, d)) {
                        f.level = Level::Confirmed;
                        f.defaultChecked = true;
                        f.checked = true;
                        f.evidence.push_back(L"关联升级: 持久化动作位于已确认目标目录内");
                        break;
                    }
                }
            }
        }
    }

    int cnt[5] = { 0, 0, 0, 0, 0 };
    for (auto& f : r.findings) cnt[(int)f.level]++;
    auto& sum = r.Add(Category::Summary, Level::Confirmed, ActionKind::None, L"扫描结论汇总", L"");
    sum.evidence.push_back(L"确认目标 " + std::to_wstring(cnt[0]) + L" 项 / 高度疑似 " + std::to_wstring(cnt[1]) +
                           L" 项 / 可疑关联 " + std::to_wstring(cnt[2]) + L" 项 / 历史痕迹 " + std::to_wstring(cnt[3]) +
                           L" 项 / 证据不足 " + std::to_wstring(cnt[4]) + L" 项");
    bool dropper = false, tm = false;
    for (auto& f : r.findings) {
        if (f.level != Level::Confirmed) continue;
        for (auto& e : f.evidence) {
            if (ContainsI(e, L"投放器")) dropper = true;
            if (ContainsI(e, L"客户端 Traffmonetizer")) tm = true;
        }
    }
    if (dropper && tm)
        sum.evidence.push_back(L"感染链判定: 第三方投放器(NetworkHelper 类) + Traffmonetizer 客户端组合感染，"
                               L"收益流向攻击者账户；须同时清除投放器、看门狗任务、自启项与全部客户端副本");
    else if (tm)
        sum.evidence.push_back(L"判定: 存在 Traffmonetizer 客户端（官方或静默部署形态）");
    if (cnt[0] == 0 && cnt[1] == 0)
        sum.evidence.push_back(L"未发现确认目标或高度疑似项；注意：解析失败项见错误列表，失败≠安全");
}

} // namespace scoring
} // namespace tk