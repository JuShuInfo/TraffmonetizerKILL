#include <windows.h>
#include "gui/mainwindow.h"
#include "app/version.h"

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\TraffKiller_SingleInstance_v1");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        MessageBoxW(nullptr, L"TraffKiller 已在运行。", L"提示", MB_OK | MB_ICONINFORMATION);
        return 0;
    }
    BOOL elevated = FALSE;
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION te{};
        DWORD cb = 0;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &cb)) elevated = te.TokenIsElevated;
        CloseHandle(tok);
    }
    if (!elevated) {
        MessageBoxW(nullptr, L"需要管理员权限运行（UAC 被拒绝）。", L"TraffKiller", MB_OK | MB_ICONERROR);
        return 1;
    }
    return tk::RunGui(hInst, nCmdShow);
}