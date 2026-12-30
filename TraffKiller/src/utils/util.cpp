#include "utils/util.h"
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace tk {

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
    return s;
}

bool ContainsI(const std::wstring& hay, const std::wstring& needle) {
    return ToLower(hay).find(ToLower(needle)) != std::wstring::npos;
}

bool EqualsI(const std::wstring& a, const std::wstring& b) { return ToLower(a) == ToLower(b); }

bool StartsWithI(const std::wstring& s, const std::wstring& prefix) {
    return s.size() >= prefix.size() && EqualsI(s.substr(0, prefix.size()), prefix);
}

bool EndsWithI(const std::wstring& s, const std::wstring& suffix) {
    return s.size() >= suffix.size() && EqualsI(s.substr(s.size() - suffix.size()), suffix);
}

std::wstring Trim(const std::wstring& s) {
    size_t b = s.find_first_not_of(L" \t\r\n\"");
    if (b == std::wstring::npos) return {};
    size_t e = s.find_last_not_of(L" \t\r\n\"");
    return s.substr(b, e - b + 1);
}

std::vector<std::wstring> Split(const std::wstring& s, wchar_t sep) {
    std::vector<std::wstring> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == sep) {
            if (i > start) out.push_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

std::wstring Join(const std::vector<std::wstring>& v, const std::wstring& sep) {
    std::wstring out;
    for (size_t i = 0; i < v.size(); ++i) { if (i) out += sep; out += v[i]; }
    return out;
}

std::wstring ReplaceAll(std::wstring s, const std::wstring& from, const std::wstring& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::wstring::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out, uint64_t maxBytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    uint64_t want = (uint64_t)sz.QuadPart;
    if (maxBytes && want > maxBytes) want = maxBytes;
    out.resize((size_t)want);
    uint64_t done = 0;
    bool ok = true;
    while (done < want) {
        DWORD chunk = (DWORD)std::min<uint64_t>(want - done, 1 << 20);
        DWORD rd = 0;
        if (!ReadFile(h, out.data() + done, chunk, &rd, nullptr) || rd == 0) { ok = false; break; }
        done += rd;
    }
    CloseHandle(h);
    out.resize((size_t)done);
    return ok;
}

std::wstring Sha256Bytes(const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::wstring hex;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return hex;
    DWORD objLen = 0, cb = 0, hashLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0);
    std::vector<uint8_t> obj(objLen), hash(hashLen);
    if (BCryptCreateHash(hAlg, &hHash, obj.data(), objLen, nullptr, 0, 0) == 0) {
        if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) == 0 &&
            BCryptFinishHash(hHash, hash.data(), hashLen, 0) == 0) {
            wchar_t buf[3];
            for (DWORD i = 0; i < hashLen; ++i) { swprintf(buf, 3, L"%02x", hash[i]); hex += buf; }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hex;
}

bool Sha256File(const std::wstring& path, std::wstring& hexOut) {
    hexOut.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD objLen = 0, cb = 0, hashLen = 0;
        BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0);
        std::vector<uint8_t> obj(objLen), hash(hashLen), buf(1 << 20);
        if (BCryptCreateHash(hAlg, &hHash, obj.data(), objLen, nullptr, 0, 0) == 0) {
            ok = true;
            for (;;) {
                DWORD rd = 0;
                if (!ReadFile(h, buf.data(), (DWORD)buf.size(), &rd, nullptr)) { ok = false; break; }
                if (rd == 0) break;
                if (BCryptHashData(hHash, buf.data(), rd, 0) != 0) { ok = false; break; }
            }
            if (ok && BCryptFinishHash(hHash, hash.data(), hashLen, 0) == 0) {
                wchar_t b[3];
                for (DWORD i = 0; i < hashLen; ++i) { swprintf(b, 3, L"%02x", hash[i]); hexOut += b; }
            } else ok = false;
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    CloseHandle(h);
    return ok;
}

bool FileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

uint64_t FileSize(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

bool EnsureDir(const std::wstring& path) {
    if (DirExists(path)) return true;
    size_t pos = 0;
    while ((pos = path.find(L'\\', pos + 1)) != std::wstring::npos) {
        std::wstring part = path.substr(0, pos);
        if (!part.empty() && part.back() != L':') CreateDirectoryW(part.c_str(), nullptr);
    }
    return CreateDirectoryW(path.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring NowStamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf(buf, 32, L"%04d%02d%02d_%02d%02d%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring FormatTime(const FILETIME& ft) {
    SYSTEMTIME st{};
    FileTimeToSystemTime(&ft, &st);
    wchar_t buf[40];
    swprintf(buf, 40, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring FormatSize(uint64_t bytes) {
    wchar_t buf[48];
    if (bytes >= 1ull << 30) swprintf(buf, 48, L"%.2f GB", bytes / 1073741824.0);
    else if (bytes >= 1ull << 20) swprintf(buf, 48, L"%.2f MB", bytes / 1048576.0);
    else if (bytes >= 1024) swprintf(buf, 48, L"%.1f KB", bytes / 1024.0);
    else swprintf(buf, 48, L"%llu B", (unsigned long long)bytes);
    return buf;
}

std::wstring SignatureInfo(const std::wstring& path) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG st = WinVerifyTrust(nullptr, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);
    if (st != ERROR_SUCCESS) return L"NotSigned";

    std::wstring subject = L"Signed";
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                         CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                         CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr, nullptr,
                         &hStore, &hMsg, nullptr)) {
        DWORD signerInfoSize = 0;
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) && signerInfoSize) {
            std::vector<uint8_t> buf(signerInfoSize);
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &signerInfoSize)) {
                auto* si = (CMSG_SIGNER_INFO*)buf.data();
                CERT_INFO ci{};
                ci.Issuer = si->Issuer;
                ci.SerialNumber = si->SerialNumber;
                PCCERT_CONTEXT cert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                if (cert) {
                    wchar_t name[256];
                    DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
                    if (n > 1) subject = L"Signed:" + std::wstring(name);
                    CertFreeCertificateContext(cert);
                }
            }
        }
        if (hMsg) CryptMsgClose(hMsg);
        if (hStore) CertCloseStore(hStore, 0);
    }
    return subject;
}

std::wstring FileVersionProduct(const std::wstring& path) {
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!sz) return {};
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return {};
    struct LANGCODE { WORD lang; WORD cp; } *lc = nullptr;
    UINT lcLen = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&lc, &lcLen) || !lcLen) return {};
    wchar_t key[128];
    swprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\ProductName", lc[0].lang, lc[0].cp);
    wchar_t* val = nullptr;
    UINT valLen = 0;
    std::wstring out;
    if (VerQueryValueW(buf.data(), key, (void**)&val, &valLen) && valLen) out = val;
    swprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\ProductVersion", lc[0].lang, lc[0].cp);
    if (VerQueryValueW(buf.data(), key, (void**)&val, &valLen) && valLen) {
        if (!out.empty()) out += L" ";
        out += val;
    }
    return out;
}

std::wstring ExtractQuotedPath(const std::wstring& cmdline) {
    std::wstring s = Trim(cmdline);
    if (s.empty()) return s;
    if (s[0] == L'"') {
        size_t e = s.find(L'"', 1);
        if (e != std::wstring::npos) return s.substr(1, e - 1);
    }
    size_t e = s.find(L".exe", 0);
    if (e != std::wstring::npos) return s.substr(0, e + 4);
    e = s.find(L' ');
    return e == std::wstring::npos ? s : s.substr(0, e);
}

std::wstring RedactTokens(const std::wstring& text) {
    std::wstring out = text;
    const wchar_t* keys[] = { L"\"Token\":\"", L"\"Token\": \"", L"RP_API_KEY=", L"npm_" };
    for (auto key : keys) {
        size_t pos = 0;
        std::wstring k = key;
        while ((pos = out.find(k, pos)) != std::wstring::npos) {
            size_t vs = pos + k.size();
            size_t ve = vs;
            while (ve < out.size() && out[ve] != L'"' && out[ve] != L'\r' && out[ve] != L'\n' && out[ve] != L' ') ++ve;
            if (ve > vs) out.replace(vs, ve - vs, L"[REDACTED]");
            pos = vs;
        }
    }
    return out;
}

std::wstring GetEnv(const wchar_t* name) {
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    if (n == 0 || n >= 32768) return {};
    return std::wstring(buf, n);
}

std::wstring LastErrorText(DWORD err) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    std::wstring out = msg ? Trim(msg) : L"error " + std::to_wstring(err);
    if (msg) LocalFree(msg);
    return out;
}

} // namespace tk