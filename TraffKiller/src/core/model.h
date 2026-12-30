#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace tk {

enum class Level { Confirmed = 0, HighSuspicion, Related, History, Weak };
enum class Category { Process, File, Registry, Task, Service, Network, Defender, Summary };

enum class ActionKind {
    None,
    KillProcess,
    DeleteFile,
    DeleteDir,
    DeleteRegValue,
    DeleteRegKey,
    DeleteTask,
    DeleteService,
    DeleteDefenderExclusion
};

struct Finding {
    int id = 0;
    Category category = Category::File;
    Level level = Level::Weak;
    ActionKind action = ActionKind::None;
    std::wstring title;
    std::wstring location;
    std::vector<std::wstring> evidence;
    // cleanup parameters
    DWORD pid = 0;
    std::wstring regRoot;      // e.g. HKLM / HKU\<sid>
    std::wstring regKey;
    std::wstring regValue;
    std::wstring taskPath;     // full task scheduler path
    std::wstring serviceName;
    std::wstring filePath;
    bool defaultChecked = false;
    bool checked = false;
    std::wstring cleanupStatus;
};

struct ScanError {
    std::wstring stage;
    std::wstring detail;
};

enum class ScanMode { Quick, Full, Deep };

struct ScanStats {
    uint64_t filesScanned = 0;
    uint64_t filesHashed = 0;
    uint64_t dirsScanned = 0;
    DWORD elapsedMs = 0;
};

struct ScanResult {
    ScanMode mode = ScanMode::Deep;
    std::vector<Finding> findings;
    std::vector<ScanError> errors;
    std::vector<std::wstring> notCovered;
    ScanStats stats;
    std::wstring startedAt;
    std::vector<std::wstring> loadedHives;
    int nextId = 1;

    Finding& Add(Category c, Level l, ActionKind a, const std::wstring& title, const std::wstring& loc) {
        Finding f;
        f.id = nextId++;
        f.category = c; f.level = l; f.action = a; f.title = title; f.location = loc;
        f.defaultChecked = (l == Level::Confirmed || l == Level::History) && a != ActionKind::None;
        f.checked = f.defaultChecked;
        findings.push_back(f);
        return findings.back();
    }
    void Err(const std::wstring& stage, const std::wstring& detail) { errors.push_back({ stage, detail }); }
};

const wchar_t* LevelName(Level l);
const wchar_t* CategoryName(Category c);

} // namespace tk