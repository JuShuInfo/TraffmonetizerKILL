#pragma once
#include "core/model.h"
#include "platform/platform.h"
#include <vector>
#include <string>

namespace tk::detection {

void ScanFiles(ScanResult& r, ScanMode mode, const std::vector<UserProfile>& profiles,
               bool& dropperConfirmed);

} // namespace tk::detection