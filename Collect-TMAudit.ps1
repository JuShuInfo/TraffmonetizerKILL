# Traffmonetizer supplementary audit collector (READ-ONLY: no changes, no kills, no deletes)
# Usage (admin PowerShell):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-TMAudit.ps1
# Output: folder TM_Audit2_<timestamp> next to this script

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$out = Join-Path $PSScriptRoot "TM_Audit2_$stamp"
New-Item -ItemType Directory -Path $out -Force | Out-Null

function Save($name, $script) {
    try { & $script | Out-File -FilePath (Join-Path $out $name) -Encoding utf8 -Width 4096 }
    catch { "ERROR: $($_.Exception.Message)" | Out-File -FilePath (Join-Path $out $name) -Encoding utf8 }
}

# 0. Environment
Save '00_env.txt' {
    "Time: $(Get-Date -Format o)"
    "Computer: $env:COMPUTERNAME  User: $env:USERNAME"
    [System.Environment]::OSVersion.VersionString
    "IsAdmin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"
}

# 1. Target processes and their parents (most important)
Save '01_processes.txt' {
    $targets = Get-CimInstance Win32_Process | Where-Object {
        $_.Name -match 'traffmonetizer|networkhelper|sysservices' -or
        $_.ExecutablePath -match 'traffmonetizer|SysServices' -or
        $_.ProcessId -in 1676,5792,3888,5824
    }
    $pids = @($targets.ProcessId) + @($targets.ParentProcessId) | Sort-Object -Unique
    Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -in $pids } |
        Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate | Format-List
}

# 2. Suspicious file NetworkHelper.exe and SysServices directory
Save '02_sysservices.txt' {
    $p = 'C:\ProgramData\SysServices\NetworkHelper.exe'
    if (Test-Path $p) {
        Get-Item $p -Force | Select-Object FullName,Length,CreationTime,LastWriteTime | Format-List
        Get-FileHash $p -Algorithm SHA256 | Format-List
        Get-AuthenticodeSignature $p | Format-List *
        (Get-Item $p).VersionInfo | Format-List *
    } else { "NOT FOUND: $p" }
    "`n--- SysServices dir ---"
    Get-ChildItem 'C:\ProgramData\SysServices' -Recurse -Force -ErrorAction SilentlyContinue |
        Select-Object FullName,Length,LastWriteTime | Format-Table -AutoSize
}

# 3. traffmonetizer copies under SYSTEM / service account profiles
Save '03_systemprofile.txt' {
    $roots = @(
        'C:\Windows\System32\config\systemprofile\AppData\Roaming\traffmonetizer',
        'C:\Windows\System32\config\systemprofile\AppData\Local\traffmonetizer',
        'C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\traffmonetizer',
        'C:\Windows\SysWOW64\config\systemprofile\AppData\Local\traffmonetizer',
        'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\traffmonetizer',
        'C:\Windows\ServiceProfiles\NetworkService\AppData\Roaming\traffmonetizer'
    )
    foreach ($r in $roots) {
        "--- $r ---"
        if (Test-Path $r) {
            Get-ChildItem $r -Recurse -Force -ErrorAction SilentlyContinue |
                Select-Object FullName,Length,LastWriteTime | Format-Table -AutoSize
            $exe = Join-Path $r 'app\Traffmonetizer.exe'
            if (Test-Path $exe) { Get-FileHash $exe -Algorithm SHA256 | Format-List }
        } else { 'not present' }
    }
}

# 4. traffmonetizer under every user profile
Save '04_allusers.txt' {
    Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        foreach ($sub in 'AppData\Roaming\traffmonetizer','AppData\Local\traffmonetizer') {
            $p = Join-Path $_.FullName $sub
            if (Test-Path $p) {
                "--- $p ---"
                Get-ChildItem $p -Force -ErrorAction SilentlyContinue |
                    Select-Object FullName,Length,LastWriteTime | Format-Table -AutoSize
            }
        }
    }
}

# 5. Services (full paths and start mode)
Save '05_services.csv' {
    Get-CimInstance Win32_Service |
        Select-Object Name,DisplayName,State,StartMode,StartName,PathName,ProcessId |
        ConvertTo-Csv -NoTypeInformation
}

# 6. Scheduled tasks (verbose)
Save '06_tasks.txt' { schtasks /query /fo LIST /v }

# 7. WMI permanent event subscriptions
Save '07_wmi.txt' {
    '--- __EventFilter ---'
    Get-CimInstance -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue | Format-List *
    '--- CommandLineEventConsumer ---'
    Get-CimInstance -Namespace root\subscription -Class CommandLineEventConsumer -ErrorAction SilentlyContinue | Format-List *
    '--- ActiveScriptEventConsumer ---'
    Get-CimInstance -Namespace root\subscription -Class ActiveScriptEventConsumer -ErrorAction SilentlyContinue | Format-List *
    '--- __FilterToConsumerBinding ---'
    Get-CimInstance -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue | Format-List *
}

# 8. Registry: uninstall keys + all common Run locations
Save '08_registry.txt' {
    $keys = @(
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{aee13073-b3b1-4bb8-a537-561790cbb6c4}',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{aee13073-b3b1-4bb8-a537-561790cbb6c4}',
        'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{aee13073-b3b1-4bb8-a537-561790cbb6c4}',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($k in $keys) { "=== $k ==="; reg query $k /s 2>&1; '' }
}

# 9. Startup folder shortcuts (all users + public)
Save '09_startup.txt' {
    $dirs = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Traffmonetizer",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Traffmonetizer"
    )
    foreach ($d in $dirs) {
        "--- $d ---"
        Get-ChildItem $d -Force -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime
    }
    Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $d = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        if (Test-Path $d) { "--- $d ---"; Get-ChildItem $d -Force | Select-Object FullName,Length }
    }
}

# 10. Current network connections (focus port 769 and target processes)
Save '10_network.txt' {
    $tm = Get-Process -Name 'Traffmonetizer','NetworkHelper' -ErrorAction SilentlyContinue
    "Target PIDs: $($tm.Id -join ',')"
    Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.RemotePort -eq 769 -or $_.OwningProcess -in $tm.Id } |
        Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | Format-Table -AutoSize
    '--- full established ---'
    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | Format-Table -AutoSize
}

# 11. DNS client cache entries for related domains
Save '11_dnscache.txt' {
    Get-DnsClientCache -ErrorAction SilentlyContinue |
        Where-Object { $_.Entry -match 'traffmonetizer|dataimpulse' -or $_.Name -match 'traffmonetizer|dataimpulse' } |
        Format-Table -AutoSize
}

# 12. Firewall rules related to targets
Save '12_firewall.txt' {
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'traff|dataimpulse|SysServices|NetworkHelper' } |
        Format-List DisplayName,Direction,Action,Enabled,Profile
}

Write-Host ""
Write-Host "Done. Output folder: $out" -ForegroundColor Green
Write-Host "Zip the whole folder and send it back. Redact any token values if you care."