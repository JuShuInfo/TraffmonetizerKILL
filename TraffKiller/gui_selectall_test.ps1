$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class W3 {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
}
"@
$BM_CLICK = 0x00F5
$LVM_GETITEMCOUNT = 0x1004
$LVM_GETITEMSTATE = 0x102C
$LVIS_STATEIMAGEMASK = 0xF000

$hwnd = [W3]::FindWindowW('TraffKillerMain', [NullString]::Value)
if ($hwnd -eq [IntPtr]::Zero) { Write-Host 'WINDOW NOT FOUND'; exit 1 }
$btnScan = [W3]::FindWindowExW($hwnd, [IntPtr]::Zero, 'Button', '开始扫描')
$btnAll  = [W3]::FindWindowExW($hwnd, [IntPtr]::Zero, 'Button', '全选')
if ($btnScan -eq [IntPtr]::Zero -or $btnAll -eq [IntPtr]::Zero) { Write-Host 'BUTTONS NOT FOUND'; exit 1 }
Write-Host 'SELECT-ALL BUTTON FOUND'

[W3]::SendMessageW($btnScan, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Seconds 2
$deadline = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 3
    if ([W3]::IsWindowEnabled($btnScan)) { break }
}
Write-Host 'SCAN DONE'

$list = [W3]::FindWindowExW($hwnd, [IntPtr]::Zero, 'SysListView32', [NullString]::Value)
Write-Host ('LIST HWND: ' + $list)
$n = [W3]::SendMessageW($list, $LVM_GETITEMCOUNT, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
function CountChecked {
    $c = 0
    for ($i = 0; $i -lt $n; $i++) {
        $st = [W3]::SendMessageW($list, $LVM_GETITEMSTATE, [IntPtr]$i, [IntPtr]$LVIS_STATEIMAGEMASK).ToInt32()
        if (($st -band 0xF000) -eq 0x2000) { $c++ }
    }
    return $c
}
Write-Host ('ITEMS: ' + $n + '  CHECKED BEFORE: ' + (CountChecked))

[W3]::SendMessageW($btnAll, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Milliseconds 500
$sb = New-Object System.Text.StringBuilder 64
[W3]::GetWindowTextW($btnAll, $sb, 64) | Out-Null
Write-Host ('AFTER SELECT-ALL: CHECKED=' + (CountChecked) + '  BUTTON LABEL=[' + $sb.ToString() + ']')

[W3]::SendMessageW($btnAll, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Milliseconds 500
[W3]::GetWindowTextW($btnAll, $sb, 64) | Out-Null
Write-Host ('AFTER DESELECT-ALL: CHECKED=' + (CountChecked) + '  BUTTON LABEL=[' + $sb.ToString() + ']')

# restore default checks by re-clicking select-all then leave app open? close app instead
$btnExp = [W3]::FindWindowExW($hwnd, [IntPtr]::Zero, 'Button', '导出报告')
[W3]::SendMessageW($btnExp, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Seconds 2
$mb = [W3]::FindWindowW('#32770', '导出成功')
if ($mb -ne [IntPtr]::Zero) {
    $ok = [W3]::FindWindowExW($mb, [IntPtr]::Zero, 'Button', '确定')
    if ($ok -ne [IntPtr]::Zero) { [W3]::SendMessageW($ok, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
}
Start-Sleep -Seconds 1
$latest = Get-ChildItem 'C:\ProgramData\TraffKiller\reports\*.txt' | Sort-Object LastWriteTime | Select-Object -Last 1
Write-Host ('REPORT: ' + $latest.FullName)
Get-Content $latest.FullName -TotalCount 40 -Encoding UTF8
[W3]::SendMessageW($hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Write-Host 'APP CLOSED'