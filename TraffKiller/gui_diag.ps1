$out = 'D:\TraffmonetizerKILL\TraffKiller\gui_diag_out.txt'
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class W2 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
}
"@
$lines = @()
$cb = [W2+EnumProc]{
    param($h, $l)
    $pid2 = 0
    [W2]::GetWindowThreadProcessId($h, [ref]$pid2) | Out-Null
    if ($pid2 -eq 15464) {
        $cls = New-Object System.Text.StringBuilder 256
        $txt = New-Object System.Text.StringBuilder 512
        [W2]::GetClassNameW($h, $cls, 256) | Out-Null
        [W2]::GetWindowTextW($h, $txt, 512) | Out-Null
        $script:lines += ('hwnd=' + $h + ' class=[' + $cls.ToString() + '] title=[' + $txt.ToString() + ']')
    }
    return $true
}
[W2]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
$lines += 'FindWindow class-only: ' + [W2]::FindWindowW('TraffKillerMain', $null)
$lines += 'FindWindow title-only: ' + [W2]::FindWindowW($null, 'TraffKiller 0.1.0 — Traffmonetizer 专杀清理 (阶段一)')
$lines | Out-File $out -Encoding utf8