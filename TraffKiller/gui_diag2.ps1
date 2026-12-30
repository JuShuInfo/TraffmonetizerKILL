Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class W4 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
}
"@
$hwnd = [W4]::FindWindowW('TraffKillerMain', [NullString]::Value)
Write-Host ('hwnd=' + $hwnd)
if ($hwnd -eq [IntPtr]::Zero) { exit 1 }
$cb = [W4+EnumProc]{ param($h,$l)
  $c = New-Object System.Text.StringBuilder 256
  $t = New-Object System.Text.StringBuilder 512
  [W4]::GetClassNameW($h,$c,256)|Out-Null; [W4]::GetWindowTextW($h,$t,512)|Out-Null
  Write-Host ('child hwnd=' + $h + ' cls=' + $c.ToString() + ' txt=' + $t.ToString())
  return $true }
[W4]::EnumChildWindows($hwnd, $cb, [IntPtr]::Zero)|Out-Null