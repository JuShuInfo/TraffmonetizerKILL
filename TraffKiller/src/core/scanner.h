#pragma once
#include "core/model.h"
#include <functional>
#include <memory>

namespace tk {

using ProgressFn = std::function<void(const std::wstring&)>;

std::unique_ptr<ScanResult> RunScan(ScanMode mode, ProgressFn progress);
const wchar_t* ModeName(ScanMode m);

} // namespace tk