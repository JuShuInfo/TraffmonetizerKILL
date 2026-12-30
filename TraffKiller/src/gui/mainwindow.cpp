#include "gui/mainwindow.h"
#include "core/scanner.h"
#include "cleanup/cleanup.h"
#include "report/report.h"
#include "detection/registry.h"
#include "platform/platform.h"
#include "utils/util.h"
#include "app/version.h"
#include <commctrl.h>
#include <memory>
#include <thread>
#include <vector>

namespace tk {

#define WM_TK_PROGRESS  (WM_APP + 1)
#define WM_TK_SCAN_DONE (WM_APP + 2)
#define WM_TK_CLEAN_DONE (WM_APP + 3)

namespace {

struct Row {
    int findingId = -1;
    std::wstring level, title, location;
};

HWND g_hwnd = nullptr, g_combo = nullptr, g_btnScan = nullptr, g_btnClean = nullptr,
     g_btnSelectAll = nullptr, g_btnReport = nullptr, g_btnAbout = nullptr,
     g_listCat = nullptr, g_listFind = nullptr, g_status = nullptr;
HFONT g_font = nullptr;
std::unique_ptr<ScanResult> g_result;
std::unique_ptr<CleanupOutcome> g_cleanup;
std::vector<Row> g_rows;
bool g_busy = false;
bool g_afterCleanupRescan = false;
bool g_refreshingList = false;
ScanMode g_lastMode = ScanMode::Deep;

const wchar_t* kCats[] = { L"全部", L"进程", L"文件", L"注册表", L"计划任务", L"服务", L"网络", L"Defender", L"汇总", L"错误/未覆盖" };

void SetStatus(const std::wstring& s) {
    SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)s.c_str());
}

void SetBusy(bool busy) {
    g_busy = busy;
    EnableWindow(g_btnScan, !busy);
    EnableWindow(g_btnClean, !busy);
    EnableWindow(g_btnSelectAll, !busy);
    EnableWindow(g_combo, !busy);
}

Category CatFromIndex(int i) {
    switch (i) {
    case 1: return Category::Process;
    case 2: return Category::File;
    case 3: return Category::Registry;
    case 4: return Category::Task;
    case 5: return Category::Service;
    case 6: return Category::Network;
    case 7: return Category::Defender;
    case 8: return Category::Summary;
    default: return Category::File;
    }
}

Finding* FindById(int id);
void UpdateSelectAllLabel();

void RebuildRows() {
    g_rows.clear();
    int sel = (int)SendMessageW(g_listCat, LB_GETCURSEL, 0, 0);
    if (sel < 0) sel = 0;
    if (!g_result) return;
    if (sel == 9) {
        for (auto& e : g_result->errors)
            g_rows.push_back({ -1, L"错误", L"[" + e.stage + L"] " + e.detail, L"" });
        for (auto& n : g_result->notCovered)
            g_rows.push_back({ -1, L"未覆盖", n, L"" });
        return;
    }
    for (auto& f : g_result->findings) {
        if (sel != 0 && f.category != CatFromIndex(sel)) continue;
        g_rows.push_back({ f.id, LevelName(f.level), f.title, f.location });
    }
}

void RefreshFindList() {
    RebuildRows();
    g_refreshingList = true;
    SendMessageW(g_listFind, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_listFind);
    int i = 0;
    for (auto& row : g_rows) {
        LVITEMW it{};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = i;
        it.pszText = (LPWSTR)row.level.c_str();
        it.lParam = row.findingId;
        ListView_InsertItem(g_listFind, &it);
        ListView_SetItemText(g_listFind, i, 1, (LPWSTR)row.title.c_str());
        ListView_SetItemText(g_listFind, i, 2, (LPWSTR)row.location.c_str());
        if (row.findingId >= 0 && g_result) {
            for (auto& f : g_result->findings) {
                if (f.id == row.findingId) {
                    ListView_SetCheckState(g_listFind, i, f.checked);
                    break;
                }
            }
        }
        ++i;
    }
    SendMessageW(g_listFind, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_listFind, nullptr, TRUE);
    g_refreshingList = false;
    UpdateSelectAllLabel();
}

Finding* FindById(int id) {
    if (!g_result) return nullptr;
    for (auto& f : g_result->findings) if (f.id == id) return &f;
    return nullptr;
}

void UpdateSelectAllLabel() {
    bool any = false, all = true;
    for (auto& row : g_rows) {
        if (row.findingId < 0) continue;
        Finding* f = FindById(row.findingId);
        if (!f) continue;
        any = true;
        if (!f->checked) all = false;
    }
    SetWindowTextW(g_btnSelectAll, (any && all) ? L"全不选" : L"全选");
}

void ToggleSelectAll() {
    if (!g_result || g_rows.empty()) return;
    bool any = false, all = true;
    for (auto& row : g_rows) {
        if (row.findingId < 0) continue;
        Finding* f = FindById(row.findingId);
        if (!f) continue;
        any = true;
        if (!f->checked) all = false;
    }
    if (!any) return;
    bool target = !all;
    for (int i = 0; i < (int)g_rows.size(); ++i) {
        if (g_rows[i].findingId < 0) continue;
        Finding* f = FindById(g_rows[i].findingId);
        if (!f) continue;
        f->checked = target;
        ListView_SetCheckState(g_listFind, i, target);
    }
    UpdateSelectAllLabel();
    SetStatus(target ? L"已全选当前列表（高度疑似项需人工复核后再清理）。" : L"已取消当前列表全部勾选。");
}

void ShowDetail(int rowIdx) {
    if (rowIdx < 0 || rowIdx >= (int)g_rows.size()) return;
    auto& row = g_rows[rowIdx];
    std::wstring text;
    if (row.findingId < 0) {
        text = row.title;
    } else {
        Finding* f = FindById(row.findingId);
        if (!f) return;
        text = L"[" + std::wstring(LevelName(f->level)) + L"] " + f->title + L"\r\n位置: " + f->location + L"\r\n\r\n";
        for (auto& e : f->evidence) text += L"• " + RedactTokens(e) + L"\r\n";
        if (!f->cleanupStatus.empty()) text += L"\r\n清理状态: " + f->cleanupStatus + L"\r\n";
        text += L"\r\n(证据中的 token 已按契约脱敏)";
    }
    MessageBoxW(g_hwnd, text.c_str(), L"证据详情", MB_OK | MB_ICONINFORMATION);
}

void StartScan(ScanMode mode) {
    if (g_busy) return;
    if (g_result) detection::UnloadHives(g_result->loadedHives);
    g_lastMode = mode;
    SetBusy(true);
    SetStatus(L"扫描中...");
    HWND hwnd = g_hwnd;
    std::thread([hwnd, mode]() {
        auto result = RunScan(mode, [hwnd](const std::wstring& s) {
            PostMessageW(hwnd, WM_TK_PROGRESS, 0, (LPARAM)new std::wstring(s));
        });
        PostMessageW(hwnd, WM_TK_SCAN_DONE, 0, (LPARAM)result.release());
    }).detach();
}

void StartCleanup() {
    if (g_busy || !g_result) return;
    int nConfirmed = 0, nHigh = 0, nOther = 0, total = 0;
    for (auto& f : g_result->findings) {
        if (!f.checked || f.action == ActionKind::None) continue;
        ++total;
        if (f.level == Level::Confirmed) ++nConfirmed;
        else if (f.level == Level::HighSuspicion) ++nHigh;
        else ++nOther;
    }
    if (total == 0) {
        MessageBoxW(g_hwnd, L"没有勾选任何可清理项。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }
    std::wstring msg = L"即将执行清理，共 " + std::to_wstring(total) + L" 项：\r\n"
        L"  确认目标 " + std::to_wstring(nConfirmed) + L" 项\r\n"
        L"  高度疑似 " + std::to_wstring(nHigh) + L" 项（默认不勾选，请确认已人工复核）\r\n"
        L"  其他 " + std::to_wstring(nOther) + L" 项\r\n\r\n"
        L"契约提醒：文件将被【直接永久删除】，无隔离区、不进回收站、不可恢复。\r\n"
        L"系统配置（注册表/任务/服务/Defender 排除项）会先备份。\r\n\r\n是否继续？";
    if (MessageBoxW(g_hwnd, msg.c_str(), L"清理确认 (1/2)", MB_YESNO | MB_ICONWARNING) != IDYES) return;
    std::wstring msg2 = L"最终确认：永久删除上述 " + std::to_wstring(total) + L" 项并结束相关进程。\r\n"
        L"清理期间将临时阻断目标网络，结束后自动恢复并强制复扫。\r\n\r\n确定执行？";
    if (MessageBoxW(g_hwnd, msg2.c_str(), L"清理确认 (2/2)", MB_YESNO | MB_ICONWARNING) != IDYES) return;

    SetBusy(true);
    SetStatus(L"清理中...");
    HWND hwnd = g_hwnd;
    ScanResult* r = g_result.get();
    std::thread([hwnd, r]() {
        auto outcome = std::make_unique<CleanupOutcome>(
            RunCleanup(*r, [hwnd](const std::wstring& s) {
                PostMessageW(hwnd, WM_TK_PROGRESS, 0, (LPARAM)new std::wstring(s));
            }));
        PostMessageW(hwnd, WM_TK_CLEAN_DONE, 0, (LPARAM)outcome.release());
    }).detach();
}

void ExportReport() {
    if (!g_result) {
        MessageBoxW(g_hwnd, L"请先执行扫描。", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }
    std::wstring dir = platform::DataRoot() + L"\\reports";
    std::wstring txt, json;
    if (WriteReports(*g_result, dir, g_cleanup.get(), txt, json)) {
        std::wstring msg = L"报告已导出:\r\n" + txt + L"\r\n" + json;
        MessageBoxW(g_hwnd, msg.c_str(), L"导出成功", MB_OK | MB_ICONINFORMATION);
    } else {
        MessageBoxW(g_hwnd, L"报告写入失败，请检查目录权限。", L"错误", MB_OK | MB_ICONERROR);
    }
}

void ShowAbout() {
    std::wstring msg =
        L"TraffKiller " TK_VERSION_STR L" (" TK_ARCH_STR L")\r\n"
        L"规则版本: " TK_RULES_VERSION L"\r\n"
        L"阶段一 · 核心查杀\r\n\r\n"
        L"设计依据: DESIGN_CONTRACT.md（43 轮共识）\r\n"
        L"清理范围: Traffmonetizer 本体/变种 + 投放器/守护链 + 同链捆绑组件\r\n"
        L"文件直接永久删除；系统配置先备份；历史痕迹只读取证。\r\n"
        L"本工具不上传任何数据。";
    MessageBoxW(g_hwnd, msg.c_str(), L"关于", MB_OK | MB_ICONINFORMATION);
}

void Layout() {
    RECT rc;
    GetClientRect(g_hwnd, &rc);
    int top = 40, leftW = 150;
    SendMessageW(g_status, WM_SIZE, 0, 0);
    RECT sb;
    GetWindowRect(g_status, &sb);
    int statusH = sb.bottom - sb.top;
    int h = rc.bottom - top - statusH;
    MoveWindow(g_combo, 8, 8, 90, 200, TRUE);
    MoveWindow(g_btnScan, 104, 7, 90, 26, TRUE);
    MoveWindow(g_btnClean, 200, 7, 90, 26, TRUE);
    MoveWindow(g_btnSelectAll, 296, 7, 90, 26, TRUE);
    MoveWindow(g_btnReport, 392, 7, 90, 26, TRUE);
    MoveWindow(g_btnAbout, 488, 7, 70, 26, TRUE);
    MoveWindow(g_listCat, 0, top, leftW, h, TRUE);
    MoveWindow(g_listFind, leftW + 4, top, rc.right - leftW - 4, h, TRUE);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_font = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH, L"Microsoft YaHei UI");
        g_combo = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                                0, 0, 0, 0, hwnd, nullptr, nullptr, nullptr);
        for (auto m : { L"深度扫描 (默认)", L"完整扫描", L"快速扫描" })
            SendMessageW(g_combo, CB_ADDSTRING, 0, (LPARAM)m);
        SendMessageW(g_combo, CB_SETCURSEL, 0, 0);
        g_btnScan = CreateWindowW(L"BUTTON", L"开始扫描", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)101, nullptr, nullptr);
        g_btnClean = CreateWindowW(L"BUTTON", L"清理选中", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)102, nullptr, nullptr);
        g_btnSelectAll = CreateWindowW(L"BUTTON", L"全选", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)107, nullptr, nullptr);
        g_btnReport = CreateWindowW(L"BUTTON", L"导出报告", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)103, nullptr, nullptr);
        g_btnAbout = CreateWindowW(L"BUTTON", L"关于", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)104, nullptr, nullptr);
        g_listCat = CreateWindowW(L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_NOTIFY | WS_VSCROLL,
                                  0, 0, 0, 0, hwnd, (HMENU)105, nullptr, nullptr);
        for (auto c : kCats) SendMessageW(g_listCat, LB_ADDSTRING, 0, (LPARAM)c);
        SendMessageW(g_listCat, LB_SETCURSEL, 0, 0);
        g_listFind = CreateWindowW(WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                                   0, 0, 0, 0, hwnd, (HMENU)106, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_listFind, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = (LPWSTR)L"级别"; col.cx = 90;
        ListView_InsertColumn(g_listFind, 0, &col);
        col.pszText = (LPWSTR)L"对象"; col.cx = 430;
        ListView_InsertColumn(g_listFind, 1, &col);
        col.pszText = (LPWSTR)L"位置"; col.cx = 420;
        ListView_InsertColumn(g_listFind, 2, &col);
        g_status = CreateWindowW(STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                 0, 0, 0, 0, hwnd, nullptr, nullptr, nullptr);
        for (HWND c : { g_combo, g_btnScan, g_btnClean, g_btnSelectAll, g_btnReport, g_btnAbout, g_listCat, g_listFind })
            SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        SetStatus(L"就绪。选择扫描模式后点击“开始扫描”。默认深度扫描。");
        Layout();
        return 0;
    }
    case WM_SIZE:
        Layout();
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == 101) {
            int sel = (int)SendMessageW(g_combo, CB_GETCURSEL, 0, 0);
            StartScan(sel == 1 ? ScanMode::Full : sel == 2 ? ScanMode::Quick : ScanMode::Deep);
        } else if (id == 102) StartCleanup();
        else if (id == 107) ToggleSelectAll();
        else if (id == 103) ExportReport();
        else if (id == 104) ShowAbout();
        else if (id == 105 && HIWORD(wp) == LBN_SELCHANGE) RefreshFindList();
        return 0;
    }
    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lp;
        if (nm->hwndFrom == g_listFind) {
            if (nm->code == NM_DBLCLK) {
                auto* ia = (LPNMITEMACTIVATE)lp;
                ShowDetail(ia->iItem);
            } else if (nm->code == LVN_ITEMCHANGED) {
                auto* lv = (LPNMLISTVIEW)lp;
                if (!g_refreshingList && (lv->uChanged & LVIF_STATE) && (lv->uNewState & LVIS_STATEIMAGEMASK) != (lv->uOldState & LVIS_STATEIMAGEMASK)) {
                    bool checked = ((lv->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
                    if (lv->lParam >= 0) {
                        Finding* f = FindById((int)lv->lParam);
                        if (f) f->checked = checked;
                    }
                }
            }
        }
        return 0;
    }
    case WM_TK_PROGRESS: {
        auto* s = (std::wstring*)lp;
        SetStatus(*s);
        delete s;
        return 0;
    }
    case WM_TK_SCAN_DONE: {
        g_result.reset((ScanResult*)lp);
        SetBusy(false);
        RefreshFindList();
        int confirmed = 0, high = 0;
        for (auto& f : g_result->findings) {
            if (f.level == Level::Confirmed) ++confirmed;
            else if (f.level == Level::HighSuspicion) ++high;
        }
        std::wstring s = L"扫描完成: 确认目标 " + std::to_wstring(confirmed) +
                         L" 项, 高度疑似 " + std::to_wstring(high) + L" 项, 错误 " +
                         std::to_wstring(g_result->errors.size()) + L" 项。双击条目查看证据。";
        SetStatus(s);
        if (g_afterCleanupRescan) {
            g_afterCleanupRescan = false;
            std::wstring msg = L"清理后强制复扫完成。\r\n\r\n" + s;
            if (g_cleanup)
                msg += L"\r\n\r\n清理合计: 成功 " + std::to_wstring(g_cleanup->deleted) +
                       L" / 等待重启 " + std::to_wstring(g_cleanup->pendingReboot) +
                       L" / 失败 " + std::to_wstring(g_cleanup->failed);
            msg += L"\r\n\r\n建议立即导出报告存档。";
            MessageBoxW(hwnd, msg.c_str(), L"复扫结果", MB_OK | MB_ICONINFORMATION);
            ExportReport();
        }
        return 0;
    }
    case WM_TK_CLEAN_DONE: {
        g_cleanup.reset((CleanupOutcome*)lp);
        std::wstring msg = L"清理执行完毕。\r\n成功 " + std::to_wstring(g_cleanup->deleted) +
                           L" / 等待重启删除 " + std::to_wstring(g_cleanup->pendingReboot) +
                           L" / 失败 " + std::to_wstring(g_cleanup->failed) +
                           L"\r\n备份: " + g_cleanup->backupDir +
                           L"\r\n\r\n按契约开始强制复扫...";
        MessageBoxW(hwnd, msg.c_str(), L"清理完成", MB_OK | MB_ICONINFORMATION);
        g_afterCleanupRescan = true;
        StartScan(g_lastMode);
        return 0;
    }
    case WM_DESTROY:
        if (g_result) detection::UnloadHives(g_result->loadedHives);
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int RunGui(HINSTANCE hInst, int nCmdShow) {
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TraffKillerMain";
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, L"TraffKillerMain",
        L"TraffKiller " TK_VERSION_STR L" — Traffmonetizer 专杀清理 (阶段一)",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1150, 720,
        nullptr, nullptr, hInst, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return (int)m.wParam;
}

} // namespace tk