$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W6 {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
}
"@
$hwnd = [W6]::FindWindowW('TraffKillerMain', [NullString]::Value)
Write-Host ('hwnd=' + $hwnd)
$btnAbout = [W6]::FindWindowExW($hwnd,[IntPtr]::Zero,'Button','关于')
Write-Host ('about btn=' + $btnAbout)
[W6]::PostMessageW($btnAbout,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Write-Host 'ABOUT POSTED'
Start-Sleep -Seconds 2
$mb = [W6]::FindWindowW('#32770','关于')
Write-Host ('ABOUT MSGBOX=' + $mb)
if ($mb -ne [IntPtr]::Zero) {
    $ok = [W6]::FindWindowExW($mb,[IntPtr]::Zero,'Button','确定')
    [W6]::SendMessageW($ok,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
    Write-Host 'ABOUT CLOSED'
}
$btnScan = [W6]::FindWindowExW($hwnd,[IntPtr]::Zero,'Button','开始扫描')
Write-Host ('scan btn enabled before=' + [W6]::IsWindowEnabled($btnScan))
[W6]::PostMessageW($btnScan,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Write-Host 'SCAN POSTED'
Start-Sleep -Seconds 3
Write-Host ('scan btn enabled after=' + [W6]::IsWindowEnabled($btnScan))