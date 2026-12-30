#include "detection/file.h"
#include "rules/rules.h"
#include "utils/util.h"
#include <set>
#include <thread>
#include <mutex>
#include <atomic>
#include <algorithm>

namespace tk::detection {

static std::set<std::wstring> g_seenFiles;
static std::set<std::wstring> g_seenDirs;
static std::mutex g_seenMtx;
bool g_dropperConfirmed = false;

static bool MarkFile(const std::wstring& p) {
    std::lock_guard<std::mutex> lk(g_seenMtx);
    return g_seenFiles.insert(ToLower(p)).second;
}
static bool MarkDir(const std::wstring& p) {
    std::lock_guard<std::mutex> lk(g_seenMtx);
    return g_seenDirs.insert(ToLower(p)).second;
}

static void AddFileFinding(ScanResult& r, const std::wstring& path, Level lv,
                           const std::wstring& hash, const std::wstring& label,
                           const std::wstring& extra) {
    if (!MarkFile(path)) return;
    auto& f = r.Add(Category::File, lv, ActionKind::DeleteFile,
                    L"目标文件: " + path.substr(path.find_last_of(L'\\') + 1), path);
    f.filePath = path;
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) {
        uint64_t sz = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
        f.evidence.push_back(L"大小: " + FormatSize(sz) + L"  修改时间: " + FormatTime(d.ftLastWriteTime));
    }
    if (!hash.empty()) f.evidence.push_back(L"SHA256: " + hash);
    if (!label.empty()) f.evidence.push_back(L"哈希命中规则: " + label);
    if (!extra.empty()) f.evidence.push_back(extra);
}

static bool CheckCampaignConfig(ScanResult& r, const std::wstring& dir) {
    bool confirmed = false;
    std::wstring sj = dir + L"\\settings.json";
    if (FileExists(sj)) {
        std::vector<uint8_t> bytes;
        if (ReadFileBytes(sj, bytes, 1 << 20)) {
            std::wstring content = Utf8ToWide(std::string((char*)bytes.data(), bytes.size()));
            if (content.find(rules::kCampaignToken) != std::wstring::npos) {
                confirmed = true;
                if (MarkFile(sj)) {
                    auto& f = r.Add(Category::File, Level::Confirmed, ActionKind::DeleteFile,
                                    L"campaign 配置(攻击者 token): settings.json", sj);
                    f.filePath = sj;
                    f.evidence.push_back(L"内容命中攻击者预置 token（收益归攻击者的直接证据，报告已脱敏）");
                }
            }
        }
    }
    std::wstring st = dir + L"\\storage.json";
    if (FileExists(st)) {
        std::vector<uint8_t> bytes;
        if (ReadFileBytes(st, bytes, 1 << 20)) {
            std::wstring content = Utf8ToWide(std::string((char*)bytes.data(), bytes.size()));
            if (content.find(rules::kCampaignDeviceGuid) != std::wstring::npos) {
                confirmed = true;
                if (MarkFile(st)) {
                    auto& f = r.Add(Category::File, Level::Confirmed, ActionKind::DeleteFile,
                                    L"campaign 配置(固定设备 GUID): storage.json", st);
                    f.filePath = st;
                    f.evidence.push_back(L"设备 GUID 为攻击者预置固定值 " + std::wstring(rules::kCampaignDeviceGuid) +
                                         L"（正常安装随机生成，全网受害机相同）");
                }
            }
        }
    }
    return confirmed;
}

static void InspectTargetDir(ScanResult& r, const std::wstring& dir, bool campaignNamed) {
    if (!DirExists(dir) || !MarkDir(dir)) return;
    bool anyConfirmed = CheckCampaignConfig(r, dir);
    bool isRepocket = false;
    std::wstring pkg = dir + L"\\package.json";
    if (FileExists(pkg)) {
        std::vector<uint8_t> bytes;
        if (ReadFileBytes(pkg, bytes, 1 << 20)) {
            std::wstring content = Utf8ToWide(std::string((char*)bytes.data(), bytes.size()));
            if (ContainsI(content, L"repocket")) isRepocket = true;
        }
    }

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring full = dir + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    (rules::IsCampaignDirName(name) || EqualsI(name, L"app")))
                    InspectTargetDir(r, full, rules::IsCampaignDirName(name));
                continue;
            }
            uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            if (sz > 200ull << 20) continue;
            std::wstring hash, label;
            if (!Sha256File(full, hash)) continue;
            if (rules::IsKnownHash(hash, label)) {
                AddFileFinding(r, full, Level::Confirmed, hash, label, L"");
                anyConfirmed = true;
                if (ContainsI(label, L"投放器")) g_dropperConfirmed = true;
            } else if (campaignNamed && (EndsWithI(name, L".exe") || EndsWithI(name, L".dll"))) {
                AddFileFinding(r, full, Level::HighSuspicion, hash, L"",
                               L"位于目标目录内的未知可执行文件（可能为变种组件）");
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    if (isRepocket) {
        auto& f = r.Add(Category::File, anyConfirmed ? Level::Confirmed : Level::Related,
                        ActionKind::DeleteDir, L"Repocket 捆绑组件目录", dir);
        f.filePath = dir;
        f.evidence.push_back(L"package.json 标识 repocket-docker（官方 Node.js 带宽客户端，被投放器捆绑部署）");
        if (anyConfirmed) f.evidence.push_back(L"与已确认投放器同目录，属同一部署链（契约 42③）");
    } else if (anyConfirmed && campaignNamed) {
        auto& f = r.Add(Category::File, Level::Confirmed, ActionKind::DeleteDir,
                        L"目标目录: " + dir.substr(dir.find_last_of(L'\\') + 1), dir);
        f.filePath = dir;
        f.evidence.push_back(L"目录内存在已确认目标文件，清理文件后移除目录本身");
    }
}

static bool SkipWalkDir(const std::wstring& name) {
    std::wstring n = ToLower(name);
    return n == L"$recycle.bin" || n == L"system volume information" || n == L"winsxs" ||
           n == L"windowsapps" || n == L"node_modules";
}

struct Candidate { std::wstring path; uint64_t size; };

static void WalkDrive(ScanResult& r, const std::wstring& dir, std::vector<Candidate>& cands,
                      std::vector<std::wstring>& campDirs, ScanStats& stats) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ++stats.dirsScanned;
            if (SkipWalkDir(name)) continue;
            if (rules::IsCampaignDirName(name)) campDirs.push_back(full);
            WalkDrive(r, full, cands, campDirs, stats);
            continue;
        }
        ++stats.filesScanned;
        uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        if (sz == 0 || sz > 200ull << 20) continue;
        std::wstring ln = ToLower(name);
        bool nameHit = ln == L"traffmonetizer.exe" || ln == L"networkhelper.exe";
        bool sizeHit = false;
        for (auto& hr : rules::FileHashes()) if (hr.size && hr.size == sz) sizeHit = true;
        bool configHit = (ln == L"settings.json" || ln == L"storage.json") &&
                         ContainsI(dir, L"traffmonetizer");
        if (nameHit || sizeHit || configHit) cands.push_back({ full, sz });
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void ScanFiles(ScanResult& r, ScanMode mode, const std::vector<UserProfile>& profiles,
               bool& dropperConfirmed) {
    g_seenFiles.clear();
    g_seenDirs.clear();
    g_dropperConfirmed = false;

    for (auto& up : profiles) {
        const wchar_t* subs[] = {
            L"\\AppData\\Roaming\\traffmonetizer", L"\\AppData\\Local\\traffmonetizer",
            L"\\AppData\\Roaming\\Traffmonetizer\\app", L"\\AppData\\Local\\Traffmonetizer\\app"
        };
        for (auto s : subs) {
            std::wstring dir = up.profilePath + s;
            if (DirExists(dir)) InspectTargetDir(r, dir, true);
        }
    }
    std::wstring pd = platform::ProgramDataDir();
    InspectTargetDir(r, pd + L"\\SysServices", true);
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((pd + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && rules::IsCampaignDirName(name))
                InspectTargetDir(r, pd + L"\\" + name, true);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    if (mode != ScanMode::Quick) {
        std::vector<Candidate> cands;
        std::vector<std::wstring> campDirs;
        for (auto& drive : platform::LocalDrives())
            WalkDrive(r, drive, cands, campDirs, r.stats);
        for (auto& d : campDirs) InspectTargetDir(r, d, true);

        unsigned nThreads = std::min(4u, std::max(1u, std::thread::hardware_concurrency()));
        std::atomic<size_t> idx{ 0 };
        std::mutex rMtx;
        auto worker = [&]() {
            for (;;) {
                size_t i = idx.fetch_add(1);
                if (i >= cands.size()) break;
                auto& c = cands[i];
                std::wstring hash, label;
                if (!Sha256File(c.path, hash)) continue;
                std::lock_guard<std::mutex> lk(rMtx);
                ++r.stats.filesHashed;
                if (rules::IsKnownHash(hash, label)) {
                    AddFileFinding(r, c.path, Level::Confirmed, hash, label, L"全盘扫描命中（含改名/移位副本）");
                    if (ContainsI(label, L"投放器")) g_dropperConfirmed = true;
                } else {
                    std::wstring ln = ToLower(c.path.substr(c.path.find_last_of(L'\\') + 1));
                    if (ln == L"traffmonetizer.exe" || ln == L"networkhelper.exe")
                        AddFileFinding(r, c.path, Level::HighSuspicion, hash, L"",
                                       L"文件名命中但哈希未知（可能为变种，需人工复核）");
                }
            }
        };
        std::vector<std::thread> pool;
        for (unsigned i = 0; i < nThreads; ++i) pool.emplace_back(worker);
        for (auto& t : pool) t.join();
    }

    if (g_dropperConfirmed) {
        std::wstring node = L"C:\\Program Files\\nodejs\\node.exe";
        if (FileExists(node)) {
            auto& f = r.Add(Category::File, Level::Related, ActionKind::None,
                            L"疑似投放器静默安装的 Node.js 运行时", node);
            f.filePath = node;
            f.evidence.push_back(L"版本信息: " + FileVersionProduct(node));
            f.evidence.push_back(L"投放器含 nodejs.org/dist/v20.18.0 MSI 静默安装逻辑；仅报告，卸载与否需人工判断（契约 42③）");
        }
    }
    dropperConfirmed = g_dropperConfirmed;

    for (auto& m : rules::MutexNames()) {
        HANDLE hm = OpenMutexW(SYNCHRONIZE, FALSE, m.c_str());
        if (hm) {
            CloseHandle(hm);
            auto& f = r.Add(Category::Process, Level::HighSuspicion, ActionKind::None,
                            L"检测到 campaign 互斥体（投放器正在运行）", m);
            f.evidence.push_back(L"互斥体 " + m + L" 存在，说明投放器进程活跃");
        }
    }
}

} // namespace tk::detection