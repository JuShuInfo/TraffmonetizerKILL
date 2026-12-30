#pragma once
#include <windows.h>
#include <string>
#include <vector>

namespace tk {

struct UserProfile {
    std::wstring sid;
    std::wstring profilePath;
    std::wstring name;
    bool serviceAccount = false;
};

namespace platform {

bool EnablePrivilege(const wchar_t* name);
void EnableAllNeededPrivileges();
std::wstring WindowsDir();
std::wstring System32Dir();
std::wstring ProgramDataDir();
std::vector<std::wstring> LocalDrives();
std::vector<UserProfile> AllProfiles();
bool IsWow64();
std::wstring OsVersionString();
std::wstring DataRoot();

} // namespace platform
} // namespace tk