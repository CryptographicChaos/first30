param([string]$S, [string]$PwFile, [string]$Mode, [string]$T = '-')
# Runs first30.ps1 with one substitution: hidden (password) prompts cannot be typed with no
# keyboard, so they are answered from a file. Everything else is the real script.
$global:__pw = [string](Get-Content $PwFile -TotalCount 1)
function Read-Host {
    param([Parameter(Position = 0)]$Prompt, [switch]$AsSecureString)
    if ($Prompt) { Write-Host ([string]$Prompt + ': ') -NoNewline }
    if ($AsSecureString) { Write-Host '(hidden)'; return (ConvertTo-SecureString $global:__pw -AsPlainText -Force) }
    $l = [Console]::In.ReadLine()
    Write-Host $l
    return $l
}
if ($T -and $T -ne '-') { . $S $Mode -Text $T } else { . $S $Mode }
