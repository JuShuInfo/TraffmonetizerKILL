#pragma once
#include "core/model.h"
#include "platform/platform.h"
#include <vector>
#include <string>

namespace tk::detection {

void ScanRegistry(ScanResult& r, const std::vector<UserProfile>& profiles,
                  std::vector<std::wstring>& loadedHives);
void UnloadHives(const std::vector<std::wstring>& loadedHives);

} // namespace tk::detection