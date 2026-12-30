#include "report/report.h"
#include "utils/util.h"
#include "platform/platform.h"
#include "app/version.h"
#include "core/scanner.h"

namespace tk {

static bool WriteTextFile(const std::wstring& path, const std::wstring& content) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::string u8 = WideToUtf8(content);
    DWORD wr = 0;
    BOOL ok = WriteFile(h, u8.data(), (DWORD)u8.size(), &wr, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

static std::wstring JsonEscape(const std::wstring& s) {
    std::wstring out;
    for (wchar_t c : s) {
        switch (c) {
        case L'"': out += L"\\\""; break;
        case L'\\': out += L"\\\\"; break;
        case L'\n': out += L"\\n"; break;
        case L'\r': out += L"\\r"; break;
        case L'\t': out += L"\\t"; break;
        default:
            if (c < 0x20) {
                wchar_t buf[8];
                swprintf(buf, 8, L"\\u%04x", c);
                out += buf;
            } else out += c;
        }
    }
    return out;
}

bool WriteReports(const ScanResult& r, const std::wstring& dir, const CleanupOutcome* cleanup,
                  std::wstring& txtPath, std::wstring& jsonPath) {
    EnsureDir(dir);
    std::wstring stamp = NowStamp();
    txtPath = dir + L"\\TraffKiller_" + stamp + L".txt";
    jsonPath = dir + L"\\TraffKiller_" + stamp + L".json";

    std::wstring header =
        L"TraffKiller 报告  版本 " TK_VERSION_STR L" (" TK_ARCH_STR L")  规则版本 " TK_RULES_VERSION L"\r\n"
        L"系统: " + platform::OsVersionString() + L"\r\n"
        L"扫描模式: " + ModeName(r.mode) + L"  开始时间: " + r.startedAt + L"\r\n"
        L"统计: 文件 " + std::to_wstring(r.stats.filesScanned) +
        L" / 目录 " + std::to_wstring(r.stats.dirsScanned) +
        L" / 哈希 " + std::to_wstring(r.stats.filesHashed) +
        L" / 耗时 " + std::to_wstring(r.stats.elapsedMs / 1000) + L" 秒\r\n\r\n";

    std::wstring txt = header;
    const Category cats[] = { Category::Process, Category::File, Category::Registry, Category::Task,
                              Category::Service, Category::Network, Category::Defender, Category::Summary };
    for (auto c : cats) {
        bool any = false;
        for (auto& f : r.findings) if (f.category == c) { any = true; break; }
        if (!any) continue;
        txt += L"==== " + std::wstring(CategoryName(c)) + L" ====\r\n";
        for (auto& f : r.findings) {
            if (f.category != c) continue;
            txt += L"[" + std::wstring(LevelName(f.level)) + L"] #" + std::to_wstring(f.id) + L" " +
                   RedactTokens(f.title) + L"\r\n";
            if (!f.location.empty()) txt += L"  位置: " + RedactTokens(f.location) + L"\r\n";
            for (auto& e : f.evidence) txt += L"  证据: " + RedactTokens(e) + L"\r\n";
            if (!f.cleanupStatus.empty()) txt += L"  清理状态: " + f.cleanupStatus + L"\r\n";
            txt += L"\r\n";
        }
    }
    if (!r.errors.empty()) {
        txt += L"==== 错误(失败≠安全) ====\r\n";
        for (auto& e : r.errors) txt += L"[" + e.stage + L"] " + e.detail + L"\r\n";
        txt += L"\r\n";
    }
    if (!r.notCovered.empty()) {
        txt += L"==== 本版本未覆盖范围 ====\r\n";
        for (auto& n : r.notCovered) txt += n + L"\r\n";
        txt += L"\r\n";
    }
    if (cleanup) {
        txt += L"==== 清理执行记录 ====\r\n";
        txt += L"备份目录: " + cleanup->backupDir + L"\r\n";
        for (auto& l : cleanup->lines) txt += RedactTokens(l) + L"\r\n";
        txt += L"合计: 成功 " + std::to_wstring(cleanup->deleted) +
               L" / 等待重启 " + std::to_wstring(cleanup->pendingReboot) +
               L" / 失败 " + std::to_wstring(cleanup->failed) + L"\r\n";
    }

    std::wstring js = L"{\n";
    js += L"  \"tool\": \"TraffKiller\",\n  \"version\": \"" TK_VERSION_STR "\",\n";
    js += L"  \"arch\": \"" TK_ARCH_STR "\",\n  \"rulesVersion\": \"" TK_RULES_VERSION "\",\n";
    js += L"  \"os\": \"" + JsonEscape(platform::OsVersionString()) + L"\",\n";
    js += L"  \"mode\": \"" + std::wstring(ModeName(r.mode)) + L"\",\n";
    js += L"  \"startedAt\": \"" + r.startedAt + L"\",\n";
    js += L"  \"stats\": {\"filesScanned\": " + std::to_wstring(r.stats.filesScanned) +
          L", \"dirsScanned\": " + std::to_wstring(r.stats.dirsScanned) +
          L", \"filesHashed\": " + std::to_wstring(r.stats.filesHashed) +
          L", \"elapsedMs\": " + std::to_wstring(r.stats.elapsedMs) + L"},\n";
    js += L"  \"findings\": [\n";
    for (size_t i = 0; i < r.findings.size(); ++i) {
        auto& f = r.findings[i];
        js += L"    {\"id\": " + std::to_wstring(f.id) +
              L", \"category\": \"" + CategoryName(f.category) +
              L"\", \"level\": \"" + LevelName(f.level) +
              L"\", \"title\": \"" + JsonEscape(RedactTokens(f.title)) +
              L"\", \"location\": \"" + JsonEscape(RedactTokens(f.location)) + L"\", \"evidence\": [";
        for (size_t j = 0; j < f.evidence.size(); ++j) {
            if (j) js += L", ";
            js += L"\"" + JsonEscape(RedactTokens(f.evidence[j])) + L"\"";
        }
        js += L"], \"checked\": " + std::wstring(f.checked ? L"true" : L"false") +
              L", \"cleanupStatus\": \"" + JsonEscape(f.cleanupStatus) + L"\"}";
        js += (i + 1 < r.findings.size()) ? L",\n" : L"\n";
    }
    js += L"  ],\n  \"errors\": [\n";
    for (size_t i = 0; i < r.errors.size(); ++i) {
        js += L"    {\"stage\": \"" + JsonEscape(r.errors[i].stage) + L"\", \"detail\": \"" +
              JsonEscape(r.errors[i].detail) + L"\"}";
        js += (i + 1 < r.errors.size()) ? L",\n" : L"\n";
    }
    js += L"  ],\n  \"notCovered\": [\n";
    for (size_t i = 0; i < r.notCovered.size(); ++i) {
        js += L"    \"" + JsonEscape(r.notCovered[i]) + L"\"";
        js += (i + 1 < r.notCovered.size()) ? L",\n" : L"\n";
    }
    js += L"  ]\n}\n";

    bool ok1 = WriteTextFile(txtPath, txt);
    bool ok2 = WriteTextFile(jsonPath, js);
    return ok1 && ok2;
}

} // namespace tk