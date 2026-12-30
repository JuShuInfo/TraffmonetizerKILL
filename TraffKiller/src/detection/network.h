#pragma once
#include "core/model.h"
#include <vector>
#include <string>

namespace tk::detection {

void ScanNetwork(ScanResult& r, const std::vector<DWORD>& targetPids);

} // namespace tk::detection