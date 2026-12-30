#pragma once
#include "core/model.h"
#include <vector>
#include <string>

namespace tk {

struct ProcInfo {
    DWORD pid = 0;
    DWORD parent = 0;
    std::wstring name;
    std::wstring path;
};

namespace detection {

std::vector<ProcInfo> EnumProcesses();
void ScanProcesses(ScanResult& r, std::vector<ProcInfo>& procs,
                   std::vector<DWORD>& targetPids, std::vector<std::wstring>& targetPaths);

} // namespace detection
} // namespace tk