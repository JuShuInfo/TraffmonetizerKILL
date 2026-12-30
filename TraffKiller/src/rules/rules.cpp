#include "rules/rules.h"
#include "utils/util.h"

namespace tk::rules {

const wchar_t* kUninstallGuid = L"{aee13073-b3b1-4bb8-a537-561790cbb6c4}";
const wchar_t* kCampaignToken = L"G1cPdpZk2ReNuiFSY1VLvUwqRqN9N4kZsh/qp949HLg=";
const wchar_t* kCampaignDeviceGuid = L"a9b2e8af-7807-4f4c-bfc0-719045d2e85c";
const wchar_t* kXorKey = L"Traffmonetizer-Payload-Encoding-v1";
const wchar_t* kSignerName = L"Bytemarket";
const uint16_t kProxyPort = 769;

const std::vector<HashRule>& FileHashes() {
    static const std::vector<HashRule> v = {
        { L"59a8e0bc6e664d2170f51eadb7e01810aa060a5f85229d292c667c684635a43f", L"官方安装器 Traffmonetizer 1.1.3.42", 3193864 },
        { L"25412ae6e1414e4890fd3aab4526d80b3bcb29f2784d99bba71e609e8c279559", L"官方内嵌载荷 payload.zip 1.1.3.42", 2721535 },
        { L"47ef118f0283aa257c3f6171afbaf3cd9cea748ed1cc44a3a9dac770b0bae3b2", L"官方客户端 Traffmonetizer.exe 1.1.3.42", 687112 },
        { L"ef3d05c118c3f31854538355a11408016370022691d72e282fffc9f74e5feafc", L"官方通信库 Base.dll 1.1.3.42", 139272 },
        { L"39f4f63721430550db0d2d5306d29a1aeaef002e30f76c04012af8f936ef65ae", L"官方卸载器 Uninstall.exe 1.1.3.42", 181768 },
        { L"e3019868c314ff655653d031c466a773483a9937376976a50abee04a556a68a3", L"攻击者投放器 NetworkHelper.exe (Go)", 10409984 },
        { L"ea7e2bad4d0d3d7a862ddf1bed0d5e8c3b81021e4e3e1235cdb73005da0a5e7a", L"campaign 客户端 Traffmonetizer.exe 1.1.3.41", 696416 },
        { L"45338852adca97d28c334f8cc4b2409030db8f7c3b8cd4b8b6749b912f9d2fd9", L"campaign 通信库 Base.dll 1.1.3.41", 136288 },
        { L"7c794d927194b7fe9a6c0a72f719baff9b6b4559264dfcdd9476dec7f12ab295", L"campaign 安装器副本 repair.exe 1.1.3.41", 3009120 },
        { L"66ecd6a1e2a671262a765be94f3d2fe7da2f11a5cb560d651d57e5ffa2b87fe1", L"campaign 卸载器 Uninstall.exe 1.1.3.41", 180320 },
    };
    return v;
}

const std::vector<DomainRule>& Domains() {
    static const std::vector<DomainRule> v = {
        { L"c1.dataimpulse.net", L"官方负载均衡入口", false },
        { L"dataimpulse.net", L"官方代理网络域", false },
        { L"data.traffmonetizer.io", L"官方更新/上报服务器", false },
        { L"blnc.traffmonetizer.com", L"旧版负载均衡入口(已失效)", true },
        { L"data.traffmonetizer.com", L"旧版更新/上报服务器(已失效)", true },
        { L"app.repocket.co", L"Repocket 登录服务器", false },
    };
    return v;
}

const std::vector<std::wstring>& IpIOCs() {
    static const std::vector<std::wstring> v = { L"3.35.171.58" };
    return v;
}

const std::vector<std::wstring>& TaskNames() {
    static const std::vector<std::wstring> v = { L"SysServicesHelper", L"SysServicesWatchdog", L"Traffmonetizer" };
    return v;
}

const std::vector<std::wstring>& RunValueNames() {
    static const std::vector<std::wstring> v = { L"Traffmonetizer", L"SysServicesHelper" };
    return v;
}

const std::vector<std::wstring>& MutexNames() {
    static const std::vector<std::wstring> v = { L"Local\\SysServicesBWMutex_v2" };
    return v;
}

bool IsKnownHash(const std::wstring& sha256, std::wstring& labelOut) {
    for (auto& r : FileHashes()) {
        if (EqualsI(r.sha256, sha256)) { labelOut = r.label; return true; }
    }
    return false;
}

bool IsTargetFileName(const std::wstring& name) {
    std::wstring n = ToLower(name);
    return n == L"traffmonetizer.exe" || n == L"networkhelper.exe" || n == L"base.dll" ||
           n == L"repair.exe" || n == L"repocket-pkg.zip" || n == L"repocket-node-win.zip" ||
           n == L"node-setup.msi";
}

bool IsCampaignDirName(const std::wstring& name) {
    std::wstring n = ToLower(name);
    return n == L"traffmonetizer" || n == L"sysservices" || n == L"repocket";
}

} // namespace tk::rules