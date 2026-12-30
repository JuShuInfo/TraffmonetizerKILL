$ErrorActionPreference = 'Stop'
$out = 'D:\TraffmonetizerKILL\TraffKiller\gui_selectall_out.txt'
Start-Transcript -Path $out -Force | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class W7 {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
}
"@
Get-Process TraffKiller_x64 -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
Start-Process 'D:\TraffmonetizerKILL\TraffKiller\build\TraffKiller_x64.exe'
Start-Sleep -Seconds 3
$hwnd = [W7]::FindWindowW('TraffKillerMain', [NullString]::Value)
if ($hwnd -eq [IntPtr]::Zero) { Write-Host 'WINDOW NOT FOUND'; Stop-Transcript|Out-Null; exit 1 }
$btnScan = [W7]::FindWindowExW($hwnd,[IntPtr]::Zero,'Button','开始扫描')
$btnAll  = [W7]::FindWindowExW($hwnd,[IntPtr]::Zero,'Button','全选')
$list    = [W7]::FindWindowExW($hwnd,[IntPtr]::Zero,'SysListView32',[NullString]::Value)
Write-Host ('hwnd=' + $hwnd + ' scan=' + $btnScan + ' all=' + $btnAll + ' list=' + $list)
[W7]::SendMessageW($btnScan,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Start-Sleep -Seconds 2
Write-Host ('after click: scanEnabled=' + [W7]::IsWindowEnabled($btnScan))
$deadline = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 3
    if ([W7]::IsWindowEnabled($btnScan)) { break }
}
$n = [W7]::SendMessageW($list,0x1004,[IntPtr]::Zero,[IntPtr]::Zero).ToInt32()
function CountChecked {
    $c = 0
    for ($i = 0; $i -lt $n; $i++) {
        $st = [W7]::SendMessageW($list,0x102C,[IntPtr]$i,[IntPtr]0xF000).ToInt32()
        if (($st -band 0xF000) -eq 0x2000) { $c++ }
    }
    return $c
}
Write-Host ('SCAN DONE items=' + $n + ' checked(default)=' + (CountChecked))
$cat = [W7]::FindWindowExW($hwnd,[IntPtr]::Zero,'ListBox',[NullString]::Value)
[W7]::SendMessageW($cat,0x0186,[IntPtr]2,[IntPtr]::Zero)|Out-Null
[W7]::SendMessageW($hwnd,0x0111,[IntPtr]65641,$cat)|Out-Null
Start-Sleep -Milliseconds 500
$n = [W7]::SendMessageW($list,0x1004,[IntPtr]::Zero,[IntPtr]::Zero).ToInt32()
Write-Host ('CATEGORY=FILE items=' + $n + ' checked=' + (CountChecked))
[W7]::SendMessageW($cat,0x0186,[IntPtr]0,[IntPtr]::Zero)|Out-Null
[W7]::SendMessageW($hwnd,0x0111,[IntPtr]65641,$cat)|Out-Null
Start-Sleep -Milliseconds 500
$n = [W7]::SendMessageW($list,0x1004,[IntPtr]::Zero,[IntPtr]::Zero).ToInt32()
Write-Host ('CATEGORY=ALL items=' + $n + ' checked(preserved)=' + (CountChecked))
$sb = New-Object System.Text.StringBuilder 64
[W7]::SendMessageW($btnAll,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Start-Sleep -Milliseconds 500
[W7]::GetWindowTextW($btnAll,$sb,64)|Out-Null
Write-Host ('AFTER SELECT-ALL checked=' + (CountChecked) + ' label=[' + $sb.ToString() + ']')
[W7]::SendMessageW($btnAll,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Start-Sleep -Milliseconds 500
[W7]::GetWindowTextW($btnAll,$sb,64)|Out-Null
Write-Host ('AFTER DESELECT-ALL checked=' + (CountChecked) + ' label=[' + $sb.ToString() + ']')
[W7]::SendMessageW($btnAll,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Start-Sleep -Milliseconds 500
[W7]::GetWindowTextW($btnAll,$sb,64)|Out-Null
Write-Host ('AFTER SELECT-ALL-AGAIN checked=' + (CountChecked) + ' label=[' + $sb.ToString() + ']')
[W7]::SendMessageW($hwnd,0x0010,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Start-Sleep -Seconds 1
Write-Host ('APP CLOSED, process alive=' + ([bool](Get-Process TraffKiller_x64 -ErrorAction SilentlyContinue)))
Stop-Transcript | Out-Null