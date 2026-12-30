#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace tk {

struct HashRule {
    std::wstring sha256;
    std::wstring label;
    uint64_t size;
};

struct DomainRule {
    std::wstring domain;
    std::wstring label;
    bool dead;
};

namespace rules {

const std::vector<HashRule>& FileHashes();
const std::vector<DomainRule>& Domains();
const std::vector<std::wstring>& IpIOCs();
const std::vector<std::wstring>& TaskNames();
const std::vector<std::wstring>& RunValueNames();
const std::vector<std::wstring>& MutexNames();

extern const wchar_t* kUninstallGuid;
extern const wchar_t* kCampaignToken;
extern const wchar_t* kCampaignDeviceGuid;
extern const wchar_t* kXorKey;
extern const wchar_t* kSignerName;
extern const uint16_t kProxyPort;

bool IsKnownHash(const std::wstring& sha256, std::wstring& labelOut);
bool IsTargetFileName(const std::wstring& name);
bool IsCampaignDirName(const std::wstring& name);

} // namespace rules
} // namespace tk