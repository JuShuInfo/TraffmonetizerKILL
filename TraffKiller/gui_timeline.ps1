$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class W5 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
}
"@
$cb = [W5+EnumProc]{ param($h,$l)
  $c = New-Object System.Text.StringBuilder 256
  [W5]::GetClassNameW($h,$c,256)|Out-Null
  if ($c.ToString() -eq 'TraffKillerMain') {
    $p = 0; [W5]::GetWindowThreadProcessId($h,[ref]$p)|Out-Null
    Write-Host ('TOPWINDOW hwnd=' + $h + ' pid=' + $p + ' enabled=' + [W5]::IsWindowEnabled($h) + ' visible=' + [W5]::IsWindowVisible($h))
  }
  return $true }
[W5]::EnumWindows($cb,[IntPtr]::Zero)|Out-Null
Get-Process TraffKiller_x64 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ('PROC pid=' + $_.Id + ' started=' + $_.StartTime + ' responding=' + $_.Responding) }

$hwnd = [W5]::FindWindowExW([IntPtr]::Zero,[IntPtr]::Zero,'TraffKillerMain',[NullString]::Value)
$btn = [W5]::FindWindowExW($hwnd,[IntPtr]::Zero,'Button','开始扫描')
$list = [W5]::FindWindowExW($hwnd,[IntPtr]::Zero,'SysListView32',[NullString]::Value)
Write-Host ('hwnd=' + $hwnd + ' btn=' + $btn + ' list=' + $list)
Write-Host ('t0 btnEnabled=' + [W5]::IsWindowEnabled($btn) + ' items=' + [W5]::SendMessageW($list,0x1004,[IntPtr]::Zero,[IntPtr]::Zero).ToInt32())
[W5]::SendMessageW($btn,0x00F5,[IntPtr]::Zero,[IntPtr]::Zero)|Out-Null
Write-Host 'CLICK RETURNED'
for ($i=0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 2
  $en = [W5]::IsWindowEnabled($btn)
  $n = [W5]::SendMessageW($list,0x1004,[IntPtr]::Zero,[IntPtr]::Zero).ToInt32()
  Write-Host ('t=' + (($i+1)*2) + 's btnEnabled=' + $en + ' items=' + $n)
  if ($en -and $i -gt 2) { break }
}