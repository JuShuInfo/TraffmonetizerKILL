#include "detection/network.h"
#include "rules/rules.h"
#include "utils/util.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <algorithm>

#pragma comment(lib, "ws2_32.lib")

namespace tk::detection {

static std::wstring Ipv4(DWORD addr) {
    in_addr a{};
    a.S_un.S_addr = addr;
    char buf[64]{};
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return Utf8ToWide(buf);
}

void ScanNetwork(ScanResult& r, const std::vector<DWORD>& targetPids) {
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (!size) { r.Err(L"网络", L"GetExtendedTcpTable 查询大小失败"); return; }
    std::vector<uint8_t> buf(size);
    DWORD rc = GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (rc != NO_ERROR) { r.Err(L"网络", L"GetExtendedTcpTable 失败: " + LastErrorText(rc)); return; }
    auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        std::wstring remote = Ipv4(row.dwRemoteAddr);
        DWORD rport = ntohs((u_short)row.dwRemotePort);
        bool pidHit = std::find(targetPids.begin(), targetPids.end(), row.dwOwningPid) != targetPids.end();
        bool portHit = rport == rules::kProxyPort;
        bool ipHit = false;
        for (auto& ip : rules::IpIOCs()) if (remote == ip) ipHit = true;
        if (!pidHit && !portHit && !ipHit) continue;
        if (row.dwState == MIB_TCP_STATE_LISTEN && !pidHit) continue;

        Level lv = pidHit ? Level::Confirmed : Level::Related;
        auto& f = r.Add(Category::Network, lv, ActionKind::None,
                        L"目标网络连接: " + remote + L":" + std::to_wstring(rport),
                        L"PID " + std::to_wstring(row.dwOwningPid));
        f.pid = row.dwOwningPid;
        f.evidence.push_back(L"本地端口 " + std::to_wstring(ntohs((u_short)row.dwLocalPort)) +
                             L"  状态 " + std::to_wstring(row.dwState));
        if (pidHit) f.evidence.push_back(L"连接属于已确认目标进程（结束进程即断开）");
        if (portHit) f.evidence.push_back(L"远程端口 769 = Traffmonetizer 代理隧道端口");
        if (ipHit) f.evidence.push_back(L"远程 IP 命中攻击者分发服务器 IOC");
    }
}

} // namespace tk::detection