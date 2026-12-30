#include "rules/rules.h"
#include "utils/util.h"
#include "detection/file.h"
#include "platform/platform.h"
#include <cstdio>
#include <iostream>

using namespace tk;

static int g_fail = 0;

static void Check(bool cond, const char* name) {
    std::cout << (cond ? "[PASS] " : "[FAIL] ") << name << "\n";
    if (!cond) ++g_fail;
}

int main(int argc, char** argv) {
    std::wstring sampleRoot = argc > 1 ? Utf8ToWide(argv[1]) : L"D:\\TraffmonetizerKILL";

    std::wstring hash;
    Check(Sha256File(sampleRoot + L"\\NetworkHelper.exe", hash) &&
          EqualsI(hash, L"e3019868c314ff655653d031c466a773483a9937376976a50abee04a556a68a3"),
          "dropper SHA256 matches IOC");
    std::wstring label;
    Check(rules::IsKnownHash(hash, label), "dropper hash hits rule library");

    Check(Sha256File(sampleRoot + L"\\_analysis\\nh_payload\\app\\Traffmonetizer.exe", hash) &&
          rules::IsKnownHash(hash, label), "campaign TM 1.1.3.41 hash hits rule library");
    Check(Sha256File(sampleRoot + L"\\_analysis\\Traffmonetizer.exe", hash) &&
          rules::IsKnownHash(hash, label), "official installer 1.1.3.42 hash hits rule library");

    Check(rules::IsTargetFileName(L"Traffmonetizer.exe") && rules::IsTargetFileName(L"NETWORKHELPER.EXE"),
          "target filename matching (case-insensitive)");
    Check(rules::IsCampaignDirName(L"SysServices") && rules::IsCampaignDirName(L"repocket"),
          "campaign dir name matching");

    std::wstring red = RedactTokens(L"{\"Token\":\"G1cPdpZk2ReNuiFSY1VLvUwqRqN9N4kZsh/qp949HLg=\"}");
    Check(red.find(L"G1cPdpZk") == std::wstring::npos && red.find(L"[REDACTED]") != std::wstring::npos,
          "token redaction");

    Check(EqualsI(ExtractQuotedPath(L"\"C:\\ProgramData\\SysServices\\NetworkHelper.exe\" -x"),
                  L"C:\\ProgramData\\SysServices\\NetworkHelper.exe"),
          "quoted path extraction");

    auto profiles = platform::AllProfiles();
    bool hasSystem = false;
    for (auto& p : profiles) if (ContainsI(p.profilePath, L"systemprofile")) hasSystem = true;
    Check(hasSystem, "service-account profiles enumerated (round 42-1)");

    ScanResult r;
    bool dropper = false;
    detection::ScanFiles(r, ScanMode::Quick, profiles, dropper);
    bool foundCampaignConfig = false;
    for (auto& f : r.findings)
        for (auto& e : f.evidence)
            if (ContainsI(e, L"token") || ContainsI(e, L"GUID")) foundCampaignConfig = true;
    std::cout << "  (quick scan on this machine: " << r.findings.size() << " findings)\n";

    std::cout << (g_fail ? "\nRESULT: FAIL\n" : "\nRESULT: ALL PASS\n");
    return g_fail ? 1 : 0;
}