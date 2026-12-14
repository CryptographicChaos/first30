param([string]$Out = 'out')
$ErrorActionPreference = 'Continue'
$root = (Get-Location).Path
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$S = Join-Path $root 'first30.ps1'
$sum = Join-Path $Out '_summary.txt'
function Note([string]$m) { Add-Content -Path $sum -Value $m }
function Check([string]$what, $ok) { Note ($(if ($ok) { 'PASS  ' } else { 'FAIL  ' }) + $what) }
Note ('os: ' + (Get-CimInstance Win32_OperatingSystem).Caption + '  ' + [Environment]::OSVersion.Version)
Note ('ps: ' + $PSVersionTable.PSVersion)
$t = $null; $e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($S, [ref]$t, [ref]$e)
Check ('parses with no errors (' + @($e).Count + ')') (@($e).Count -eq 0)
foreach ($x in @($e)) { Note ('    ' + $x.Extent.StartLineNumber + ': ' + $x.Message) }
$bad = 'is not recognized as|CategoryInfo|FullyQualifiedErrorId|Exception calling|on a null-valued|Cannot bind|Cannot find|Cannot convert|ParserError|char:\d+|Cannot index|Method invocation failed|does not contain a method'
function Run-Mode {
    param([string]$Name, [string[]]$ModeArgs, [string[]]$Answers = @(), [int]$Sec = 240, [string]$Script = $S, [string]$Exe = 'powershell.exe')
    $ans = Join-Path $env:RUNNER_TEMP ('a_' + $Name + '.txt')
    $lines = @($Answers) + @(1..40 | ForEach-Object { '' })
    [IO.File]::WriteAllLines($ans, [string[]]$lines)
    $o = Join-Path $Out ($Name + '.txt')
    $cmd = $Exe + ' -NoProfile -ExecutionPolicy Bypass -File "' + $Script + '" ' + ($ModeArgs -join ' ') + ' < "' + $ans + '" > "' + $o + '" 2>&1'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath cmd.exe -ArgumentList ('/d /c "' + $cmd + '"') -PassThru -WindowStyle Hidden
    $null = $p.Handle
    $to = $false
    if (-not $p.WaitForExit($Sec * 1000)) { $to = $true; & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null; Start-Sleep 2 }
    $txt = @(); if (Test-Path $o) { $txt = @(Get-Content $o -ErrorAction SilentlyContinue) }
    $errs = @($txt | Where-Object { $_ -match $bad })
    Note (('{0,-16} exit={1} sec={2} timeout={3} lines={4} errlines={5}' -f $Name, $p.ExitCode, [int]$sw.Elapsed.TotalSeconds, $to, $txt.Count, $errs.Count))
    $errs | Select-Object -First 6 | ForEach-Object { $l = [string]$_; if ($l.Length -gt 200) { $l = $l.Substring(0, 200) }; Note ('      ' + $l) }
}
function New-Pw { $c = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'; (-join (1..16 | ForEach-Object { $c[(Get-Random -Maximum $c.Length)] })) + 'aB3#' }
function Test-Cred([string]$u, [string]$p) {
    try { Add-Type -AssemblyName System.DirectoryServices.AccountManagement; $pc = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine'); return $pc.ValidateCredentials($u, $p) } catch { return $false }
}
$pw1 = New-Pw; $pw2 = New-Pw; $pw3 = New-Pw
$sec1 = ConvertTo-SecureString $pw1 -AsPlainText -Force
New-LocalUser -Name f30a -Password $sec1 | Out-Null
New-LocalUser -Name f30b -Password $sec1 | Out-Null
Add-LocalGroupMember -Group Administrators -Member f30b
Add-LocalGroupMember -Group Users -Member f30a
Check 'setup: the two test accounts exist' ([bool](Get-LocalUser f30a -ErrorAction SilentlyContinue) -and [bool](Get-LocalUser f30b -ErrorAction SilentlyContinue))
Check 'setup: the first test password works' (Test-Cred 'f30a' $pw1)
function Run-Drv {
    param([string]$Name, [string]$Mode, [string]$T, [string[]]$Answers = @(), [string]$Pw, [int]$Sec = 150)
    $pf = Join-Path $env:RUNNER_TEMP 'pf.txt'
    [IO.File]::WriteAllText($pf, $Pw)
    $drv = Join-Path $root 't\drv.ps1'
    Run-Mode $Name @('-S', ('"' + $S + '"'), '-PwFile', ('"' + $pf + '"'), '-Mode', $Mode, '-T', $T) $Answers $Sec $drv
    Remove-Item $pf -Force -ErrorAction SilentlyContinue
}
$sp = Get-Service Spooler -ErrorAction SilentlyContinue
if ($sp) { Stop-Service Spooler -Force -ErrorAction SilentlyContinue; Set-Service Spooler -StartupType Disabled }
& sc.exe create f30odd binPath= 'C:\Users\Public\f30odd.exe' start= auto 2>&1 | Out-Null
Note ('setup: users f30a f30b made, Spooler ' + $(if ($sp) { 'stopped and disabled' } else { 'not on this box' }) + ', service f30odd made with a program in C:\Users\Public')
Note '--- new options, Windows PowerShell 5.1'
Run-Mode 'where' @('where')
Run-Mode 'services_list' @('services')
if ($sp) {
    Run-Mode 'services_fix' @('services') @('Spooler', 'yes', 'yes', 'yes')
    $g = Get-CimInstance Win32_Service -Filter "Name='Spooler'"
    Check ('services: Spooler set back to Automatic (is ' + $g.StartMode + ')') ($g.StartMode -eq 'Auto')
    Check ('services: Spooler started (is ' + $g.State + ')') ($g.State -eq 'Running')
}
Run-Mode 'services_odd' @('services') @('f30odd', 'no', 'no')
$so = Get-Content (Join-Path $Out 'services_list.txt') -ErrorAction SilentlyContinue
Check 'services: the service in C:\Users\Public is listed' ([bool]($so | Where-Object { $_ -match 'f30odd' }))
Run-Mode 'clock_show' @('clock')
$tz0 = (Get-TimeZone).Id
Run-Mode 'clock_zone' @('clock') @('3', 'Pacific Standard Time', 'yes')
Check ('clock: time zone changed from ' + $tz0 + ' to ' + (Get-TimeZone).Id) ((Get-TimeZone).Id -eq 'Pacific Standard Time')
Run-Mode 'clock_sync' @('clock') @('1', 'time.windows.com', 'yes')
Run-Mode 'clock_follow' @('clock') @('2', 'time.windows.com', 'yes')
$w = (& w32tm.exe /query /configuration 2>&1 | Out-String)
Check 'clock: w32time now follows time.windows.com' ($w -match 'time\.windows\.com')
Run-Mode 'clock_bad' @('clock') @('1', 'no-such-server.invalid', 'yes')
Run-Mode 'user_list' @('user')
Run-Mode 'user_disable' @('user', '-Text', 'f30a') @('1', 'yes')
Check 'user: f30a disabled' ((Get-LocalUser f30a).Enabled -eq $false)
Run-Mode 'user_enable' @('user', '-Text', 'f30a') @('5', 'yes')
Check 'user: f30a enabled again' ((Get-LocalUser f30a).Enabled -eq $true)
Run-Mode 'user_admin' @('user', '-Text', 'f30b') @('2', 'yes', 'yes')
Check 'user: f30b taken out of Administrators' (-not [bool](Get-LocalGroupMember Administrators | Where-Object { $_.Name -match '\\f30b$' }))
Run-Drv 'setpass' 'setpass' 'f30a' @('yes') $pw2
Check 'setpass: old password no longer works' (-not (Test-Cred 'f30a' $pw1))
Check 'setpass: new password works' (Test-Cred 'f30a' $pw2)
Run-Drv 'user_newpw' 'user' 'f30a' @('4', 'yes') $pw3
Check 'user choice 4: new password works' (Test-Cred 'f30a' $pw3)
Run-Mode 'user_remove' @('user', '-Text', 'f30a') @('3', 'yes', 'yes', 'yes')
Check 'user: f30a removed' (-not [bool](Get-LocalUser f30a -ErrorAction SilentlyContinue))
$copy = Join-Path $env:RUNNER_TEMP 'first30.ps1'
Copy-Item $S $copy -Force
Add-Content -Path $copy -Value '# changed by someone' -Encoding Ascii
$h0 = (Get-FileHash $copy -Algorithm SHA256).Hash
Run-Mode 'refresh' @('refresh') @('yes', 'yes') 240 $copy
$h1 = (Get-FileHash $copy -Algorithm SHA256).Hash
Check 'refresh: the copy was replaced by the download' ($h0 -ne $h1 -and (Test-Path $copy))
Run-Mode 'menu' @('menu') @('33', '', '', '', '34', '', '', '', 'q') 180
Run-Mode 'menu_view' @('menu') @('30', 'v', '', '', 'v', 'q', '', 'q') 180
$mv = Get-Content (Join-Path $Out 'menu_view.txt') -ErrorAction SilentlyContinue
Check 'view: V after a menu choice shows the result again in screens' ([bool]($mv | Where-Object { $_ -match '-- lines 1 to|-- end --' }))
Run-Mode 'cheat' @('cheat') @('5', '1', 'exit', '', '', '19', 'q', '20', '', '', '', '15', 'q', '4', '', '1', '', '') 240
$ct = Get-Content (Join-Path $Out 'cheat.txt') -ErrorAction SilentlyContinue
Check 'cheat: lists commands for a topic' ([bool]($ct | Where-Object { $_ -match 'netstat -ano' }))
Check 'cheat: the shell opened and came back' ([bool]($ct | Where-Object { $_ -match 'Back in first30' }))
Check 'cheat: by-symptom, numbers and locked-out pages show' (([bool]($ct | Where-Object { $_ -match 'SOMETHING IS WRONG' })) -and ([bool]($ct | Where-Object { $_ -match 'PORT NUMBERS' })) -and ([bool]($ct | Where-Object { $_ -match 'LOCKED OUT: get back in' })))
Run-Mode 'whyE' @('why') @('1', 'sysemctl restart ssh', 'no', '', '1', 'Get-Service -Nmae Spooler', 'no', '', '1', 'Get-Content <file>', 'no', '', '1', 'Get-Item C:\no-such-file-here', 'yes', '', '1', 'Get-Date', 'yes', '', '3', 'Access is denied', '', '') 240
$wt = Get-Content (Join-Path $Out 'whyE.txt') -ErrorAction SilentlyContinue
Check 'E: names a mistyped Linux command, and the Windows way to do it' (([bool]($wt | Where-Object { $_ -match 'no command called "sysemctl"' })) -and ([bool]($wt | Where-Object { $_ -match 'Restart-Service' })))
Check 'E: sees a mistyped option and lists the real ones' (([bool]($wt | Where-Object { $_ -match 'has no option called -Nmae' })) -and ([bool]($wt | Where-Object { $_ -match '-Name' })))
Check 'E: sees a placeholder left in the line' ([bool]($wt | Where-Object { $_ -match 'still has a placeholder in it: <file>' }))
Check 'E: runs a command and explains its error' (([bool]($wt | Where-Object { $_ -match 'what it says' })) -and ([bool]($wt | Where-Object { $_ -match 'does not exist: a typing slip' })))
Check 'E: a command that works is reported as working' ([bool]($wt | Where-Object { $_ -match 'nothing in its answer is an error' }))
Check 'E: explains a typed error message' ([bool]($wt | Where-Object { $_ -match 'Run as administrator' }))
$wt | Where-Object { $_ -match 'Get-Item|what it says|Result:|means|^\s+\d\. |Cannot find' } | Select-Object -Last 9 | ForEach-Object { $x = [string]$_; if ($x.Length -gt 170) { $x = $x.Substring(0, 170) }; Note ('      ' + $x) }
Run-Mode 'cheat19' @('cheat') @('19', '4', '1', 'exit', '', '', '', '') 180
$c9 = Get-Content (Join-Path $Out 'cheat19.txt') -ErrorAction SilentlyContinue
Check 'cheat 19: lists what you see, then steps to pick' (([bool]($c9 | Where-Object { $_ -match 'A service will not start' })) -and ([bool]($c9 | Where-Object { $_ -match 'This step:' })) -and ([bool]($c9 | Where-Object { $_ -match 'Back in first30' })))
foreach ($n in 1..16) { Run-Mode ('c19_' + $n) @('cheat') @('19', [string]$n, '', '', '') 60 }
$cc = foreach ($n in 1..16) { $f = Join-Path $Out ('c19_' + $n + '.txt'); ('' + $n + '=' + @(Get-Content $f -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s+\d+  \S' }).Count) }
Note ('      cheat 19 steps listed per item on this box (item=lines, the item list itself included): ' + ($cc -join ' '))
Run-Mode 'shellfail' @('shell') @('sysemctl-nope', 'exit') 60
$sf = Join-Path 'C:\ProgramData\bk' 'shell_fails.txt'
if ((Test-Path $sf) -and (Select-String -Path $sf -Pattern 'sysemctl-nope' -Quiet)) { Check 'the script''s shell remembers the command that failed, with what it said' $true }
else { Note 'INFO  the failed-command list could not be tried here: with no keyboard the shell shows no prompt, and the prompt is what writes it down' }
Run-Mode 'logs' @('logs') @('A', '', '', '', '', '', '', '', '1', '', '') 240
$lt = Get-Content (Join-Path $Out 'logs.txt') -ErrorAction SilentlyContinue
Check 'logs: lists named logs with line counts' (@($lt | Where-Object { $_ -match '\(\d+ lines\)' }).Count -gt 4)
Check 'logs: failed logons are found, and come first' ([bool]($lt | Where-Object { $_ -match '^\s+1  FAILED LOGONS' }))
Check 'logs: account and group changes are found' ([bool]($lt | Where-Object { $_ -match 'ACCOUNT AND GROUP CHANGES' }))
Check 'logs: A shows them all, each under its name' (@($lt | Where-Object { $_ -match '^=================== ' }).Count -gt 4)
Note ('      logs found on this box: ' + ((@($lt | Where-Object { $_ -match '^\s+\d+  [A-Z]' } | ForEach-Object { (($_ -replace '^\s+\d+\s+', '') -split ':')[0] } | Select-Object -Unique) -join '; ')))
foreach ($n in 1..18) { if ($n -ne 15) { Run-Mode ('cheat_t' + $n) @('cheat') @([string]$n, '', '') 120 } }
$counts = foreach ($n in 1..18) { if ($n -ne 15) { $f = Join-Path $Out ('cheat_t' + $n + '.txt'); $k = @(Get-Content $f -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s+\d+  \S' }).Count; ('' + $n + '=' + $k) } }
Note ('      cheat sheet lines listed per topic on this box: ' + ($counts -join ' '))
try {
    Import-Module PSReadLine -ErrorAction Stop
    [Microsoft.PowerShell.PSConsoleReadLine]::AddToHistory('first30-history-probe')
    $hp = (Get-PSReadLineOption).HistorySavePath
    Check 'up arrow: PowerShell accepted the command into its history' ([bool](Get-Content $hp -Tail 3 -ErrorAction SilentlyContinue | Where-Object { $_ -match 'first30-history-probe' }))
} catch { Note ('INFO  up arrow probe could not run with no keyboard here: ' + $_.Exception.Message) }
Note '--- every other mode, Windows PowerShell 5.1, Enter at every question'
Run-Mode 'sos' @('sos') @('q', 'q', 'q', 'q') 120
foreach ($m in 'recon', 'backup', 'hunt', 'c2', 'audit', 'bugs', 'plumbing', 'domain', 'facts', 'notes', 'nets', 'reminders', 'why', 'kick', 'newadmin', 'update', 'trip', 'bait', 'quiet', 'restore', 'scrub', 'decoy', 'lock-svc', 'protect', 'ad', 'advuln', 'harden', 'report', 'block', 'unblock', 'trace', 'evidence', 'note', 'undo-quiet', 'undo-harden', 'unprotect', 'undo-lock-svc') {
    Run-Mode $m @($m) @() 200
}
if ($env:F30_CHEATRUN -eq '1') {
$src = Get-Content $S -Raw
$m = [regex]::Match($src, "(?s)\`$script:ChData = @'\r?\n(.*?)\r?\n'@")
$tried = 0; $failed = 0
if ($m.Success) {
    foreach ($l in ($m.Groups[1].Value -split "\r?\n")) {
        $q = $l -split ' ## ', 4
        if ($q.Count -lt 4) { continue }
        $cmd = $q[2].Trim()
        if ($cmd -match '<[^>]+>|\{ME\}') { continue }
        if ($cmd -match '^(Set-|Remove-|New-|Restart-|Start-|Stop-|Disable-|Close-|net user|net share|iisreset|sfc|w32tm /config|w32tm /resync|tzutil /s|netsh advfirewall (import|export|firewall add)|ipconfig /flushdns|secedit|Backup-GPO|Get-GPOReport|gpupdate|gpresult /h|Compress-|Expand-|Copy-|robocopy|reg export|Export-)' -or $cmd -match 'appcmd.exe (add|restore|start)|Start-MpScan|Backup-GPO') { continue }
        $need = $q[1].Trim()
        $skip = $false
        foreach ($c in ($need -split ',')) {
            if ($c -eq 'dc' -or $c -eq 'dom') { $skip = $true }
            if ($c -like 'c:*' -and -not (Get-Command $c.Substring(2) -ErrorAction SilentlyContinue)) { $skip = $true }
            if ($c -like 'f:*' -and -not (Test-Path ([Environment]::ExpandEnvironmentVariables($c.Substring(2))))) { $skip = $true }
            if ($c -like 's:*' -and -not (Get-Service $c.Substring(2) -ErrorAction SilentlyContinue)) { $skip = $true }
        }
        if ($skip) { continue }
        $tried++
        $err = $null
        try { $r = Invoke-Expression $cmd 2>&1 | Out-String } catch { $err = $_.Exception.Message }
        $bad2 = ($err -or ($r -match 'is not recognized as|ParserError|Cannot bind|A parameter cannot be found|Cannot find path|Unexpected token|Missing '))
        if ($bad2) { $failed++; Note ('      CHEAT LINE FAILED: ' + $cmd); $t2 = [string]$err + ' ' + (([string]$r) -replace '\s+', ' '); if ($t2.Length -gt 220) { $t2 = $t2.Substring(0, 220) }; Note ('          ' + $t2) }
    }
}
Check ('cheat: ran every read-only command with no placeholder (' + $tried + ' tried, ' + $failed + ' failed)') ($tried -gt 40 -and $failed -eq 0)
}
Run-Mode 'all' @('all') @() 400
if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) {
    Note '--- PowerShell 7'
    foreach ($m in 'where', 'services', 'clock', 'user', 'recon', 'hunt', 'audit') { Run-Mode ('ps7_' + $m) @($m) @() 300 $S 'pwsh.exe' }
}
Get-ChildItem $Out -File | ForEach-Object { if ($_.Length -gt 400kb) { $c = Get-Content $_.FullName -TotalCount 3000; Set-Content $_.FullName $c } }
exit 0
