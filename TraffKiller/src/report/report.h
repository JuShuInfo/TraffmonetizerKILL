#pragma once
#include "core/model.h"
#include "cleanup/cleanup.h"
#include <string>

namespace tk {

bool WriteReports(const ScanResult& r, const std::wstring& dir, const CleanupOutcome* cleanup,
                  std::wstring& txtPath, std::wstring& jsonPath);

} // namespace tk