#pragma once
#include "core/model.h"
#include "core/scanner.h"
#include <string>
#include <vector>

namespace tk {

struct CleanupOutcome {
    std::wstring backupDir;
    std::vector<std::wstring> lines;
    int deleted = 0;
    int pendingReboot = 0;
    int failed = 0;
    bool networkRestored = true;
};

CleanupOutcome RunCleanup(ScanResult& r, ProgressFn progress);

} // namespace tk