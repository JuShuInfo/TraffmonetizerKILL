$ErrorActionPreference = 'Stop'
$out = 'D:\TraffmonetizerKILL\TraffKiller\gui_test_out.txt'
Start-Transcript -Path $out -Force | Out-Null

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
}
"@
$BM_CLICK = 0x00F5

$hwnd = [W]::FindWindowW('TraffKillerMain', [NullString]::Value)
if ($hwnd -eq [IntPtr]::Zero) { Write-Host 'MAIN WINDOW NOT FOUND'; Stop-Transcript | Out-Null; exit 1 }
[W]::SetForegroundWindow($hwnd) | Out-Null
Write-Host ('HWND: ' + $hwnd)

$btnScan = [W]::FindWindowExW($hwnd, [IntPtr]::Zero, 'Button', '开始扫描')
$btnExp  = [W]::FindWindowExW($hwnd, [IntPtr]::Zero, 'Button', '导出报告')
if ($btnScan -eq [IntPtr]::Zero -or $btnExp -eq [IntPtr]::Zero) { Write-Host 'BUTTONS NOT FOUND'; Stop-Transcript | Out-Null; exit 1 }

[W]::SendMessageW($btnScan, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Write-Host 'SCAN CLICKED (deep default)'
Start-Sleep -Seconds 3

$deadline = (Get-Date).AddMinutes(25)
$done = $false
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    if ([W]::IsWindowEnabled($btnScan)) { $done = $true; break }
}
if (-not $done) { Write-Host 'SCAN TIMEOUT'; Stop-Transcript | Out-Null; exit 1 }
Write-Host 'SCAN FINISHED (button re-enabled)'

[W]::SendMessageW($btnExp, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Seconds 2
$mb = [W]::FindWindowW('#32770', '导出成功')
if ($mb -ne [IntPtr]::Zero) {
    $ok = [W]::FindWindowExW($mb, [IntPtr]::Zero, 'Button', '确定')
    if ($ok -ne [IntPtr]::Zero) { [W]::SendMessageW($ok, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
}
Start-Sleep -Seconds 1
$latest = Get-ChildItem 'C:\ProgramData\TraffKiller\reports\*.txt' | Sort-Object LastWriteTime | Select-Object -Last 1
Write-Host ('REPORT: ' + $latest.FullName)
Write-Host '---- first 120 lines ----'
Get-Content $latest.FullName -TotalCount 120 -Encoding UTF8
Stop-Transcript | Out-Null