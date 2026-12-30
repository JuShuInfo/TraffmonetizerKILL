#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace tk {

std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::wstring ToLower(std::wstring s);
bool ContainsI(const std::wstring& hay, const std::wstring& needle);
bool EqualsI(const std::wstring& a, const std::wstring& b);
bool StartsWithI(const std::wstring& s, const std::wstring& prefix);
bool EndsWithI(const std::wstring& s, const std::wstring& suffix);
std::wstring Trim(const std::wstring& s);
std::vector<std::wstring> Split(const std::wstring& s, wchar_t sep);
std::wstring Join(const std::vector<std::wstring>& v, const std::wstring& sep);
std::wstring ReplaceAll(std::wstring s, const std::wstring& from, const std::wstring& to);

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out, uint64_t maxBytes = 0);
bool Sha256File(const std::wstring& path, std::wstring& hexOut);
std::wstring Sha256Bytes(const uint8_t* data, size_t len);
bool FileExists(const std::wstring& path);
bool DirExists(const std::wstring& path);
uint64_t FileSize(const std::wstring& path);
bool EnsureDir(const std::wstring& path);
std::wstring NowStamp();
std::wstring FormatTime(const FILETIME& ft);
std::wstring FormatSize(uint64_t bytes);

// "NotSigned" / "Signed:<subject>" / "Invalid" / "Unknown"
std::wstring SignatureInfo(const std::wstring& path);
std::wstring FileVersionProduct(const std::wstring& path);

std::wstring ExtractQuotedPath(const std::wstring& cmdline);
std::wstring RedactTokens(const std::wstring& text);

std::wstring GetEnv(const wchar_t* name);
std::wstring LastErrorText(DWORD err);

} // namespace tk