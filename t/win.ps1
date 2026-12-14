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
& net.exe user f30a $pw1 /add 2>&1 | Out-Null
& net.exe user f30b $pw1 /add 2>&1 | Out-Null
& net.exe localgroup Administrators f30b /add 2>&1 | Out-Null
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
Run-Mode 'setpass' @('setpass', '-Text', 'f30a') @('yes', $pw2, $pw2)
Check 'setpass: old password no longer works' (-not (Test-Cred 'f30a' $pw1))
Check 'setpass: new password works' (Test-Cred 'f30a' $pw2)
Run-Mode 'user_newpw' @('user', '-Text', 'f30a') @('4', 'yes', $pw3, $pw3)
Check 'user choice 4: new password works' (Test-Cred 'f30a' $pw3)
Run-Mode 'user_remove' @('user', '-Text', 'f30a') @('3', 'yes', 'yes', 'yes')
Check 'user: f30a removed' (-not [bool](Get-LocalUser f30a -ErrorAction SilentlyContinue))
$copy = Join-Path $env:RUNNER_TEMP 'first30.ps1'
Copy-Item $S $copy -Force
$h0 = (Get-FileHash $copy -Algorithm SHA256).Hash
Run-Mode 'refresh' @('refresh') @('yes', 'yes') 240 $copy
$h1 = (Get-FileHash $copy -Algorithm SHA256).Hash
Check 'refresh: the copy was replaced by the download' ($h0 -ne $h1 -and (Test-Path $copy))
Run-Mode 'menu' @('menu') @('33', '', '', '', '34', '', '', '', 'q') 180
Note '--- every other mode, Windows PowerShell 5.1, Enter at every question'
foreach ($m in 'recon', 'backup', 'hunt', 'c2', 'audit', 'bugs', 'plumbing', 'domain', 'facts', 'notes', 'nets', 'reminders', 'findpass', 'why', 'sos', 'kick', 'newadmin', 'update', 'trip', 'bait', 'quiet', 'restore', 'scrub', 'decoy', 'lock-svc', 'protect', 'ad', 'advuln', 'harden', 'report', 'block', 'unblock', 'trace', 'evidence', 'note', 'undo-quiet', 'undo-harden', 'unprotect', 'undo-lock-svc') {
    Run-Mode $m @($m) @() 300
}
Run-Mode 'all' @('all') @() 900
if (Get-Command pwsh.exe -ErrorAction SilentlyContinue) {
    Note '--- PowerShell 7'
    foreach ($m in 'where', 'services', 'clock', 'user', 'recon', 'hunt', 'audit') { Run-Mode ('ps7_' + $m) @($m) @() 300 $S 'pwsh.exe' }
}
Get-ChildItem $Out -File | ForEach-Object { if ($_.Length -gt 400kb) { $c = Get-Content $_.FullName -TotalCount 3000; Set-Content $_.FullName $c } }
exit 0
