#!/bin/sh
# mac30.sh - the "first 30 minutes" kit for macOS. It also runs on Chrome OS
# (ChromeOS Flex, Chromium OS) when the device is in developer mode.
# Written and maintained by kernel.panic.
#
# NEW PLAYER? Run it with no mode and pick from the menu:
#     sudo sh mac30.sh
# The menu says what each choice does and whether it changes anything on the box.
# Learn mode (on in the menu) prints the plain command behind every check, so you
# can run it yourself and see how it works. From the command line:
#     sudo sh mac30.sh learn hunt
#
# macOS keeps some folders away from Terminal, even for root. For the full picture,
# give Terminal "Full Disk Access" once: System Settings > Privacy & Security >
# Full Disk Access > turn on Terminal (older macOS: System Preferences > Security &
# Privacy > Privacy). Over SSH this is not needed when Remote Login allows full
# disk access. The script says so when a check could not read something.
#
if [ -z "$MAC30_CLEAN" ] && [ -f "$0" ] && [ -x /usr/bin/env ]; then
    exec /usr/bin/env -i MAC30_CLEAN=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        HOME="${HOME:-/var/root}" TERM="${TERM:-dumb}" PAGER=cat \
        VAULT="${VAULT:-}" MAXMB="${MAXMB:-500}" OURNETS="${OURNETS:-}" \
        LEARN="${LEARN:-}" SUDO_USER="${SUDO_USER:-}" LOCKWAIT="${LOCKWAIT:-}" \
        SSH_CLIENT="${SSH_CLIENT:-}" /bin/sh "$0" "$@"
fi
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH
LC_ALL=C
export LC_ALL

OS=other
case "$(uname -s 2>/dev/null)" in
    Darwin) OS=mac ;;
    Linux) grep -q '^CHROMEOS_RELEASE' /etc/lsb-release 2>/dev/null && OS=cros ;;
esac

if [ -z "$VAULT" ]; then
    case "$OS" in mac) VAULT=/var/root/bk ;; cros) VAULT=/mnt/stateful_partition/bk ;; *) VAULT=/root/bk ;; esac
fi
MAXMB=${MAXMB:-500}
M30_SRC='https://raw.githubusercontent.com/cryptographicchaos/first30/main/mac30.sh'
HOST=$(hostname 2>/dev/null | cut -d. -f1)
[ -n "$HOST" ] || HOST=host
TS=$(date +%m%d-%H%M%S)
BASE="$VAULT/baseline_$HOST.txt"
NOTES="$VAULT/notes.txt"
PROTECT="$VAULT/protect.txt"
LASTOUT="$VAULT/last_result.txt"
SCRIPT=''
if [ -f "$0" ]; then
    case "$0" in /*) SCRIPT=$0 ;; *) SCRIPT="$(pwd)/$0" ;; esac
fi
PB=/usr/libexec/PlistBuddy
ALF=/usr/libexec/ApplicationFirewall/socketfilterfw
KICK=/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart

# Game-day settings saved in the vault (root only): your networks.
if [ -z "$OURNETS" ] && [ -s "$VAULT/ournets.txt" ]; then OURNETS=$(cat "$VAULT/ournets.txt" 2>/dev/null); fi

say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
now_utc() { date -u '+%Y-%m-%d %H:%M UTC'; }

# macOS has no "timeout" command. tmo SECONDS COMMAND... stops a command that hangs,
# so one stuck tool never freezes the whole script.
tmo() {
    tm_s=$1; shift
    if have timeout; then timeout "$tm_s" "$@"; return $?; fi
    "$@" &
    tm_p=$!
    ( trap 'kill "$tm_k" 2>/dev/null; exit 0' TERM; sleep "$tm_s" & tm_k=$!; wait "$tm_k"; kill "$tm_p" 2>/dev/null ) >/dev/null 2>&1 &
    tm_w=$!
    wait "$tm_p" 2>/dev/null; tm_r=$?
    kill "$tm_w" 2>/dev/null
    return $tm_r
}

# Everything this script prints goes through this filter. Red team can put hidden
# characters in file names, process names and log lines: a carriage return can make
# "curl evil | sh" look like a harmless comment, and escape codes can rewrite the
# screen. Here every hidden or non-English character shows as a ?.
sanitize() { sed 's/[^[:print:][:blank:]]/?/g'; }

# File times and sizes: macOS (BSD) and Chrome OS (GNU) spell these differently.
mtime() { if [ "$OS" = mac ]; then stat -f %m "$1" 2>/dev/null; else stat -c %Y "$1" 2>/dev/null; fi; }
fsize() { if [ "$OS" = mac ]; then stat -f %z "$1" 2>/dev/null; else stat -c %s "$1" 2>/dev/null; fi; }
fowner() { if [ "$OS" = mac ]; then stat -f '%Su %Sp' "$1" 2>/dev/null; else stat -c '%U %A' "$1" 2>/dev/null; fi; }
# Owner as a number and the mode, like "0 -rw-r--r--". The number cannot be fooled by a second account with UID 0.
fown() { if [ "$OS" = mac ]; then stat -f '%u %Sp' "$1" 2>/dev/null; else stat -c '%u %A' "$1" 2>/dev/null; fi; }
hm_of() { if [ "$OS" = mac ]; then date -r "$1" '+%H:%M' 2>/dev/null; else date -d "@$1" '+%H:%M' 2>/dev/null; fi; }
mins_ago() { ma_t=$(mtime "$1"); [ -n "$ma_t" ] || { say 0; return; }; say $(( ($(date +%s) - ma_t) / 60 )); }

# A fingerprint of a file. hashf gives the whole SHA-256; seal gives a short one,
# like 3f9a-21c0-77de. Write the baseline's seal on paper. If it ever changes,
# someone edited the baseline to hide what they did.
hashf() {
    if have shasum; then shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    elif have sha256sum; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif have openssl; then openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}'
    else cksum "$1" 2>/dev/null | awk '{print $1}'; fi
}
seal() { hashf "$1" | cut -c1-12 | sed 's/^\(....\)\(....\)\(....\)$/\1-\2-\3/'; }
short() { hashf "$1" | cut -c1-10; }

need_root() {
    if [ "$(id -u)" != "0" ]; then
        say "Run this as root. Use: sudo sh mac30.sh"
        exit 1
    fi
    umask 077
    if [ -L "$VAULT" ]; then
        say "$VAULT is a link to somewhere else. Someone set a trap: tell your lead, and use VAULT=/other/dir."
        exit 1
    fi
    mkdir -p "$VAULT" && chmod 700 "$VAULT"
    # A link planted inside the vault would make this script write over another file.
    for nr_f in "$VAULT"/* "$VAULT"/.[!.]*; do
        [ -L "$nr_f" ] || continue
        say "WARNING: $nr_f was a link to $(readlink "$nr_f" 2>/dev/null). Removed. Someone has been in the vault: tell your lead."
        rm -f "$nr_f"
    done
    trap 'rm -f "$VAULT"/.t_*."$$" 2>/dev/null' EXIT
    trap 'exit 1' INT TERM
}
T() { say "$VAULT/.t_$1.$$"; }

# A line in the team notes, written by this script when it changes something, so
# the team's own changes are easy to tell apart from red team's in the hunt.
autonote() {
    [ -d "$VAULT" ] || return 0
    printf '%s  %s  mac30: %s\n' "$(now_utc)" "$HOST" "$*" >> "$NOTES"
    chmod 600 "$NOTES" 2>/dev/null
}

# ---------------------------------------------------------------- output helpers
# Every check starts with sec. flag marks the check as "something to look at" for
# the summary at the end. nxt prints what to do about it.
FOUND='' NFOUND=0 CUR=''
sec() {
    CUR=$2
    say ""
    say "== $2"
    [ -n "$LEARN" ] && learn "$1"
}
flag() {
    case "$FOUND" in *"|$CUR|"*) return 0 ;; esac
    FOUND="$FOUND|$CUR|"
    NFOUND=$((NFOUND + 1))
}
ok() { say "  ok: $*"; }
nxt() { say "  Next: $*"; }
why() { say "  Why: $*"; }
byhand() { say "  By hand: $*"; }
ind() { sanitize | sed 's/^/  /'; }
# The first N lines. Unlike head, it reads everything, so the command before it never dies of a closed pipe.
first() { awk -v n="$1" 'NR <= n'; }

pause() {
    say ""
    say "Press Enter to go back to the menu (V and Enter reads the last result again, a screen at a time)."
    read -r pa_k || exit 0
    case "$pa_k" in [Vv]) do_view ;; esac
}
ask() {   # ask "question" -> answer in $ANS
    say ""
    say "$1"
    read -r ANS || exit 0
}
# A yes/no question. Only the full word yes counts, so nothing happens by accident.
yes_ask() {
    ask "$1 Type yes to go ahead (anything else skips):"
    [ "$ANS" = yes ]
}
keep() { if [ -d "$VAULT" ]; then tee "$LASTOUT"; chmod 600 "$LASTOUT" 2>/dev/null; else cat; fi; }
do_view() {   # the last result again, 20 lines at a time, for screens that cannot scroll back
    [ -s "$LASTOUT" ] || { say "Nothing saved yet."; return 0; }
    dv_n=$(wc -l < "$LASTOUT" | tr -d ' '); dv_i=1
    while [ "$dv_i" -le "$dv_n" ]; do
        sed -n "${dv_i},$((dv_i + 19))p" "$LASTOUT"
        dv_i=$((dv_i + 20))
        [ "$dv_i" -le "$dv_n" ] || break
        say "-- line $((dv_i - 1)) of $dv_n. Enter = more, q and Enter = stop --"
        read -r dv_k || return 0
        case "$dv_k" in [Qq]*) return 0 ;; esac
    done
}

valid_ip() {   # an IPv4 address, or address/bits
    printf '%s\n' "$1" | grep -E -q '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$' || return 1
    printf '%s\n' "${1%/*}" | awk -F. '{exit !($1 <= 255 && $2 <= 255 && $3 <= 255 && $4 <= 255)}'
}
in_net() {   # is the IPv4 address $1 inside $2 (an address, or address/bits)?
    awk -v ip="$1" -v net="$2" 'BEGIN {
        if (split(net, n, "/") < 2) n[2] = 32
        if (split(ip, a, ".") != 4 || split(n[1], b, ".") != 4) exit 1
        m = 2 ^ (32 - n[2])
        x = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]
        y = ((b[1] * 256 + b[2]) * 256 + b[3]) * 256 + b[4]
        exit !(int(x / m) == int(y / m))
    }'
}
is_private() {   # loopback, link-local and the private ranges
    case "$1" in 127.*|10.*|192.168.*|169.254.*|0.0.0.0|'*') return 0 ;; esac
    in_net "$1" 172.16.0.0/12
}
outside() {   # is this address outside your team's networks? (never, when no networks are set)
    [ -n "$OURNETS" ] || return 1
    case "$1" in 127.*|169.254.*|0.0.0.0|'*'|'') return 1 ;; esac
    for ou_n in $OURNETS; do in_net "$1" "$ou_n" && return 1; done
    return 0
}
protected_list() { [ -s "$PROTECT" ] && awk '{print $1}' "$PROTECT" | sort -u; }
is_protected() {   # is_protected ADDRESS_OR_NET -> 0 if it touches a protected address
    for pp in $(protected_list); do
        in_net "${pp%/*}" "$1" && return 0
        in_net "${1%/*}" "$pp" && return 0
    done
    return 1
}
blocked_list() { [ -f "$VAULT/blocked.txt" ] && awk '{print $1}' "$VAULT/blocked.txt" | sort -u; }

# Read a password without showing it. It stays in memory only: never in a file,
# the command line or the history (a command line shows up in ps for everyone).
read_secret() {   # read_secret "prompt" -> $SECRET
    SECRET=''
    say "$1"
    trap 'stty echo 2>/dev/null; exit 1' INT TERM
    [ -t 0 ] && stty -echo 2>/dev/null
    read -r SECRET || SECRET=''
    [ -t 0 ] && stty echo 2>/dev/null
    trap 'exit 1' INT TERM
    say ""
}

# Paths where real software is never installed, but droppers and agents are.
odd_path() {
    case "$1" in
        /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/Users/Shared/*|/var/folders/*|/private/var/folders/*) return 0 ;;
        /dev/shm/*|/run/*|/home/chronos/user/Downloads/*|/home/chronos/user/MyFiles/*) return 0 ;;
        /Users/*/Downloads/*|/Users/*/Desktop/*|/Users/*/Documents/*|/Users/*/Public/*|/Users/*/Library/Caches/*|/Library/Caches/*) return 0 ;;
        */.*) return 0 ;;
    esac
    return 1
}
# A command line that downloads and runs something, or opens a shell to the network.
oneliner() {
    printf '%s\n' "$1" | grep -E -i -q 'curl |wget |/dev/tcp/|base64|nc -|ncat |socat |mkfifo|bash -i|sh -i|zsh -i|osascript|python[0-9.]* -c|perl -e|ruby -e|openssl s_client|\| *(ba|z)?sh|eval |launchctl (load|submit|bootstrap)|chmod \+x /tmp|scp |ssh .*-R'
}

# Learn mode: the plain command you can type yourself, and why the check matters.
learn() {
    l_c='' l_w=''
    if [ "$OS" = cros ]; then cros_learn "$1"; else
    case "$1" in
        self) l_c='csrutil status    and    codesign -v /bin/ps && echo still Apple'"'"'s'
              l_w='with SIP on, nobody (not even root) can swap the system'"'"'s own tools. With it off, check them before you trust them.' ;;
        last) l_c='ls -t /var/root/bk/snap_*   (snapshots, newest first)    then    diff <older> <newer>'
              l_w='shows only the newest changes, so what red team did 10 minutes ago is not buried under the morning.' ;;
        files) l_c='find /etc /Library/LaunchDaemons /Library/LaunchAgents -type f -cmin -30'
               l_w='-cmin uses the change time the system keeps. touch can fake the modified time, not this one.' ;;
        base) l_c='diff /var/root/bk/baseline_<host>.txt <newest snapshot>'
              l_w='everything that changed since the start of the game. Long by now; read part 1 first.' ;;
        accounts) l_c="dscl . -list /Users UniqueID | awk '\$2 == 0 || \$2 >= 500'    and    dscl . -list /Users IsHidden"
                  l_w='a second UID 0 account is root. An account with a UID under 500, or marked hidden, does not show at the login window or in System Settings.' ;;
        admins) l_c='dscl . -read /Groups/admin GroupMembership'
                l_w='on a Mac every member of the admin group can run sudo. Red team does not need a new account if it can add an old one here.' ;;
        sudo) l_c='cat /etc/sudoers ; ls -la /etc/sudoers.d ; cat /etc/sudoers.d/*'
              l_w='one NOPASSWD line gives an account root with no password, and survives every password change.' ;;
        keys) l_c='cat /var/root/.ssh/authorized_keys /Users/*/.ssh/authorized_keys'
              l_w='a planted key logs in with no password, even after every password is changed.' ;;
        sshd) l_c='sshd -T | grep -i -E "permitroot|passwordauth|emptypass|authorizedkeys"   (the settings sshd really uses)'
              l_w='one setting can let root in with a password, or read keys from a file nobody checks.' ;;
        logins) l_c="who ; last | head ; log show --last 1h --style compact --predicate 'process BEGINSWITH \"sshd\"' | grep -E 'Accepted|Failed'"
                l_w='red team logs in with real accounts. Know who is on your box, and from where.' ;;
        launchd) l_c='ls -la /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents    then    plutil -p <file>    and    codesign -dv <its program>'
                 l_w='a launchd job is how nearly every Mac backdoor comes back after a reboot or a kill. Real ones run signed programs from /Applications or /Library, not from /tmp.' ;;
        items) l_c='sfltool dumpbtm | grep -E "Name|URL|Executable" ; crontab -l -u <name> ; atq ; defaults read /Library/Preferences/com.apple.loginwindow LoginHook'
               l_w='login items, hooks, cron and at are the other ways to start by itself. Most hunts only look at launchd.' ;;
        shellinit) l_c='cat ~/.zshrc ~/.zshenv ~/.zprofile /etc/zshrc    and    type sudo   (type says if sudo is really an alias or a function)'
                   l_w='these run every time a terminal opens. An alias or function named sudo can steal the password you type.' ;;
        auth) l_c='grep -v "^#" /etc/pam.d/sshd /etc/pam.d/sudo /etc/pam.d/login ; ls /Library/Security/SecurityAgentPlugins ; security authorizationdb read system.privilege.admin'
              l_w='these decide who may log in and when a password is asked. One changed line can let anyone in, or stop asking for the admin password.' ;;
        system) l_c='csrutil status ; spctl --status ; kmutil showloaded --list-only | grep -v com.apple ; systemextensionsctl list ; profiles list -all'
                l_w='SIP and Gatekeeper are what stop a program from changing the system or running unchecked. Extensions and profiles reach deeper than any app.' ;;
        rat) l_c='ps -axo pid,user,comm | grep -i -E "teamviewer|anydesk|vnc|ngrok|tailscale" ; ls /Applications'
             l_w='a remote-access tool is a way back in that survives password changes.' ;;
        procs) l_c='ps -axo pid,user,comm    then    lsof -p <pid> | grep txt | head -1    and    codesign -dv <that file>'
               l_w='Apple and real developers sign their programs. What red team builds is unsigned or "adhoc", and often runs from /tmp or a hidden folder.' ;;
        listen) l_c='lsof -nP -iTCP -sTCP:LISTEN ; lsof -nP -iUDP'
                l_w='every listening port is a door. A new one is a service someone started, or a bind shell.' ;;
        sharing) l_c='launchctl print-disabled system ; sharing -l ; cupsctl | grep share'
                 l_w='each sharing service is a way in with a password red team may already have. On what is scored, off for the rest.' ;;
        net) l_c='scutil --dns | grep nameserver ; scutil --proxy ; cat /etc/hosts ; ifconfig | grep PROMISC ; pfctl -s info | head -1'
             l_w='a changed DNS server, a proxy or a hosts line sends your traffic to red team without touching any program.' ;;
        web) l_c='grep -r -l -E "eval\(|shell_exec\(|system\(|base64_decode\(" /Library/WebServer/Documents'
             l_w='a web shell runs any command typed into a web page, as the web server'"'"'s account.' ;;
        temp) l_c='ls -la /tmp /var/tmp /Users/Shared'
              l_w='droppers and agents land here, often with a dot in front of the name so Finder and plain ls hide them.' ;;
        extra) l_c='find /usr/local /opt /Library /Users /tmp -perm -4000 -type f ; ls -la /usr/local/bin ; pfctl -sn ; ls -la /Library/PrivilegedHelperTools'
               l_w='a copy of a shell with the set-user-ID bit gives root to anyone who runs it. /usr/local/bin is searched before /usr/bin, so a file named sudo there runs first.' ;;
        tamper) l_c='ls -lO /etc/hosts   (uchg or schg = locked)    and    ls -l /var/log'
                l_w='red team locks their backdoor files so even root cannot remove them, and clears logs to hide what happened.' ;;
        power) l_c='sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" "select service, client, auth_value from access"'
               l_w='Full Disk Access, Accessibility and Screen Recording let a program read every file, type keys and watch the screen. Given to a shell, every script has them.' ;;
        talk|c2) l_c='lsof -nP -iTCP -sTCP:ESTABLISHED   (each line: the program, and the address it is talking to)'
                 l_w='an agent has to call home. A program that keeps calling the same outside address is the one to check.' ;;
        bugs|bugs2) l_c='sw_vers ; sudo -V | head -1 ; csrutil status ; spctl --status ; softwareupdate -l'
                    l_w='red team scans for famous old holes and default settings first. Each fixed one is one less way in.' ;;
        lockdown) l_c='cat /etc/pf.anchors/mac30 ; pfctl -a mac30 -sr ; pfctl -s info | head -1'
                  l_w='pf reads the rules top to bottom; "quick" means the first rule that fits decides. pass in ... port { 22, 80 } lets those in; the last line drops the rest.' ;;
        block) l_c='pfctl -a mac30 -t mac30_blocked -T show ; pfctl -a mac30 -sr ; pfctl -s info | head -1'
               l_w='pf drops every packet from and to the address. The application firewall cannot do that: it only knows programs.' ;;
        harden) l_c='each step prints the command it runs'
                l_w='every step closes one door red team uses on a fresh Mac. Each one can break a scored service, so each one asks.' ;;
        domain) l_c='dsconfigad -show ; dscl /Search -read / CSPSearchPath ; id <domain user>'
                l_w='a Mac joined to a domain trusts it. Domain admins are often admins of the Mac too, and logins fail when the clock is 5 minutes off.' ;;
        findpass) l_c='grep -n -i -E "passw|sshpass| -p " ~/.zsh_history ~/.bash_history'
                  l_w='a password typed in a command stays in the history file, readable by anyone who gets that account.' ;;
        clock) l_c='date -u ; systemsetup -getusingnetworktime ; sntp <time server>'
               l_w='Kerberos refuses a login when the clocks differ by more than 5 minutes. Moving a clock breaks every domain login at once.' ;;
        *) return 0 ;;
    esac
    fi
    [ -n "$l_c" ] || return 0
    say "  [learn] by hand: $l_c"
    say "  [learn] why: $l_w"
}

# ================================================================ macOS
# ---------------------------------------------------------------- macOS: facts about the box
MACV='' VNUM=0
mac_version() {   # VNUM: 1015 = 10.15, 1300 = 13, 2600 = 26 ...
    MACV=$(sw_vers -productVersion 2>/dev/null)
    mv_a=${MACV%%.*}; mv_r=${MACV#*.}; mv_b=${mv_r%%.*}
    case "$mv_a" in ''|*[!0-9]*) mv_a=0 ;; esac
    case "$mv_b" in ''|*[!0-9]*) mv_b=0 ;; esac
    if [ "$mv_a" = 10 ]; then VNUM=$((1000 + mv_b)); else VNUM=$((mv_a * 100)); fi
}
mac_name() { say "macOS $MACV ($(sw_vers -buildVersion 2>/dev/null), $(uname -m))"; }

# macOS hides some folders from Terminal unless it has Full Disk Access (10.14 and later).
FDA=''
fda_ok() {
    if [ -z "$FDA" ]; then
        FDA=yes
        if [ "$VNUM" -ge 1014 ] && [ -e "/Library/Application Support/com.apple.TCC/TCC.db" ]; then
            head -c 1 "/Library/Application Support/com.apple.TCC/TCC.db" >/dev/null 2>&1 || FDA=no
        fi
    fi
    [ "$FDA" = yes ]
}
fda_note() {
    fda_ok && return 0
    say "  NOTE: Terminal does not have Full Disk Access, so macOS hid some files from this check."
    say "        System Settings > Privacy & Security > Full Disk Access > turn on Terminal, then run it again."
}

# One line per local account: name|uid|shell|hidden|home
users_table() {
    ut=$(T ut)
    dscl . -list /Users UniqueID 2>/dev/null > "$ut.1"
    dscl . -list /Users UserShell 2>/dev/null > "$ut.2"
    dscl . -list /Users IsHidden 2>/dev/null > "$ut.3"
    dscl . -list /Users NFSHomeDirectory 2>/dev/null > "$ut.4"
    awk -v a="$ut.1" -v b="$ut.2" -v c="$ut.3" -v d="$ut.4" '
        FILENAME == a {uid[$1] = $NF; ord[++n] = $1; next}
        FILENAME == b {sh[$1] = $NF; next}
        FILENAME == c {hid[$1] = $NF; next}
        FILENAME == d {k = $1; sub(/^[^ ]+ +/, ""); home[k] = $0; next}
        END {for (i = 1; i <= n; i++) {k = ord[i]; print k "|" uid[k] "|" (sh[k] == "" ? "-" : sh[k]) "|" (hid[k] == "" ? "0" : hid[k]) "|" home[k]}}
    ' "$ut.1" "$ut.2" "$ut.3" "$ut.4"
    rm -f "$ut.1" "$ut.2" "$ut.3" "$ut.4"
}
real_shell() { case "$1" in */false|*/nologin|-|'') return 1 ;; esac; return 0; }
# People: accounts a person logs in with (UID 500 and up, name not starting with _).
people() { users_table | awk -F'|' '$2 >= 500 && $1 !~ /^_/ && $1 != "nobody" {print $1}'; }
# name|home for root and every person, when the home folder exists.
homes() {
    users_table | awk -F'|' '$1 == "root" || $2 == 0 || ($2 >= 500 && $1 !~ /^_/ && $1 != "nobody") {print $1 "|" $5}' | while IFS='|' read -r ho_u ho_h; do
        # root's record lists its home twice ("/var/root /private/var/root"): take the first that is a folder
        if [ -n "$ho_h" ] && [ ! -d "$ho_h" ]; then ho_h=${ho_h%% *}; fi
        [ -n "$ho_h" ] && [ -d "$ho_h" ] && say "$ho_u|$ho_h"
    done
}
admin_members() {   # everyone with admin rights: the admin group's list, plus people who are in it through another group
    am=$(T am)
    dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership: *//' | tr ' ' '\n' | grep -v '^$' > "$am"
    for am_u in $(people); do
        grep -q -x "$am_u" "$am" && continue
        dsmemberutil checkmembership -U "$am_u" -G admin 2>/dev/null | grep -q 'is a member' && say "$am_u" >> "$am"
    done
    sort -u "$am"; rm -f "$am"
}
is_admin() { admin_members | grep -q -x "$1"; }
account_off() { dscl . -read "/Users/$1" AuthenticationAuthority 2>/dev/null | grep -q 'DisabledUser'; }
# Does root have a password of its own? On a Mac it normally has none (admins use sudo).
root_enabled() {
    dscl . -read /Users/root AuthenticationAuthority 2>/dev/null | grep -q '^AuthenticationAuthority:' && return 0
    re_p=$(dscl . -read /Users/root Password 2>/dev/null | sed 's/^Password: *//')
    [ -n "$re_p" ] && [ "$re_p" != '*' ]
}

# Who signed a program: apple, a developer (dev:TEAM Name), adhoc (signed by nobody),
# unsigned, script, or missing. Apple and known developers sign their programs.
# What red team builds or downloads is unsigned or "adhoc".
sig_of() {
    [ -e "$1" ] || { say missing; return 0; }
    if [ -f "$1" ] && [ "$(head -c 2 "$1" 2>/dev/null)" = '#!' ]; then say script; return 0; fi
    have codesign || { say unknown; return 0; }
    so=$(codesign -dv --verbose=2 "$1" 2>&1)
    case "$so" in
        *"not signed at all"*) say unsigned; return 0 ;;
        *"Signature=adhoc"*) say adhoc; return 0 ;;
    esac
    so_n=$(printf '%s\n' "$so" | sed -n 's/^Authority=\(Developer ID Application: \)\{0,1\}//p' | first 1)
    [ -n "$so_n" ] || { say unsigned; return 0; }
    case "$so_n" in
        *"Software Signing"*|Apple*)
            # the name alone proves nothing: "anchor apple" asks macOS whether the signature really leads back to Apple
            if tmo 8 codesign -v -R='anchor apple' "$1" >/dev/null 2>&1; then say apple; return 0; fi
            tmo 8 codesign -v "$1" >/dev/null 2>&1; so_r=$?
            case "$so_r" in 1|3) say "broken (signed by Apple, but the file was changed)"; return 0 ;; esac
            if tmo 8 codesign -v -R='anchor apple generic' "$1" >/dev/null 2>&1; then say "dev:$so_n"; else say "broken (the name says $so_n, but it is NOT Apple's certificate)"; fi
            return 0 ;;
    esac
    tmo 8 codesign -v "$1" >/dev/null 2>&1; so_r=$?
    case "$so_r" in 1|3) say "broken (signature of $so_n does not match the file)" ;; *) say "dev:$so_n" ;; esac
}
sig_bad() { case "$1" in unsigned|adhoc|broken*|missing) return 0 ;; esac; return 1; }

# The real program file behind a process ID (ps shows only the name it was started with).
exe_of() { lsof -a -p "$1" -d txt -Fn 2>/dev/null | awk '/^n\// {print substr($0, 2); exit}'; }
# pid|user|program file for every process, in one pass.
exe_table() {
    et=$(T et)
    ps -axo pid=,user= 2>/dev/null | awk '{print $1, $2}' > "$et"
    lsof -a -d txt -Fpn 2>/dev/null | awk -v m="$et" '
        BEGIN {while ((getline l < m) > 0) {split(l, a, " "); u[a[1]] = a[2]}}
        /^p/ {p = substr($0, 2); got = 0; next}
        /^n\// && !got {got = 1; print p "|" (u[p] == "" ? "?" : u[p]) "|" substr($0, 2)}'
    rm -f "$et"
}

# What a launchd job file (.plist) runs: PROG = the program, ARGS = its whole command line.
plist_prog() {
    PROG=$($PB -c 'Print :Program' "$1" 2>/dev/null)
    ARGS=$($PB -c 'Print :ProgramArguments' "$1" 2>/dev/null | sed '1d;$d;s/^ *//' | tr '\n' ' ')
    [ -n "$PROG" ] || PROG=$($PB -c 'Print :ProgramArguments:0' "$1" 2>/dev/null)
    case "$PROG" in *"Does Not Exist"*|*"Error"*) PROG='' ;; esac
    [ -n "$ARGS" ] || ARGS=$PROG
}
# Why a startup item looks wrong. Sets WHY (empty = nothing stands out).
judge() {   # judge PROGRAM "COMMAND LINE" [PLIST]
    WHY=''
    ju_p=$1
    case "$ju_p" in '') WHY="no program named;" ;; /*) ;; *) ju_q=$(command -v "$ju_p" 2>/dev/null); [ -n "$ju_q" ] && ju_p=$ju_q ;; esac
    if [ -n "$ju_p" ]; then
        odd_path "$ju_p" && WHY="${WHY}program sits in a temporary, shared or hidden folder;"
        case "$ju_p" in
            /*) if [ ! -e "$ju_p" ]; then WHY="${WHY}program file is missing;"
                else
                    ju_s=$(sig_of "$ju_p")
                    case "$ju_s" in unsigned|adhoc) WHY="${WHY}program is not signed by Apple or a known developer ($ju_s);" ;; broken*) WHY="${WHY}$ju_s;" ;; esac
                fi ;;
        esac
    fi
    oneliner "$2" && WHY="${WHY}command line downloads something or opens a shell;"
    for ju_w in $2; do
        case "$ju_w" in /*) odd_path "$ju_w" && [ "$ju_w" != "$ju_p" ] && { WHY="${WHY}runs a file from a temporary, shared or hidden folder ($ju_w);"; break; } ;; esac
    done
    if [ -n "$3" ] && [ -f "$3" ]; then
        $PB -c 'Print :EnvironmentVariables' "$3" 2>/dev/null | grep -q 'DYLD_' && WHY="${WHY}loads an extra library into the program (DYLD_);"
        case "$3" in
            /Library/*) ju_o=$(fown "$3")
                case "$ju_o" in 0\ -rw-r--r--*|0\ -rw-------*|0\ -r--r--r--*|0\ -rw-r-----*|0\ -r--------*) ;; *) WHY="${WHY}job file can be changed by a normal account ($(fowner "$3"));" ;; esac ;;
        esac
        ju_l=$($PB -c 'Print :Label' "$3" 2>/dev/null)
        case "$ju_l" in com.apple.*) case "$3" in /System/*) ;; *) WHY="${WHY}Apple-looking name, but it is not in /System;" ;; esac ;; esac
    fi
}
# Every folder launchd reads job files from, outside /System.
launch_dirs() {
    for ld in /Library/LaunchDaemons /Library/LaunchAgents; do [ -d "$ld" ] && say "$ld"; done
    homes | while IFS='|' read -r ld_u ld_h; do
        for ld in "$ld_h/Library/LaunchAgents" "$ld_h/Library/LaunchDaemons"; do [ -d "$ld" ] && say "$ld"; done
    done
}
launch_files() { launch_dirs | while read -r lf_d; do for lf_f in "$lf_d"/*; do [ -f "$lf_f" ] && say "$lf_f"; done; done; }

# Listening ports: proto|address:port|program|account|pid
listen_table() {
    lsof -nP +c 0 -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print "tcp|" $9 "|" $1 "|" $3 "|" $2}' | sort -u
    lsof -nP +c 0 -iUDP 2>/dev/null | awk 'NR > 1 && $9 !~ /->/ && $9 !~ /:\*$/ {print "udp|" $9 "|" $1 "|" $3 "|" $2}' | sort -u
}
port_hint() {   # what usually listens on this port on a Mac
    case "$1" in
        22) say "Remote Login (SSH)" ;; 5900) say "Screen Sharing / VNC" ;; 3283) say "Remote Management (Apple Remote Desktop)" ;;
        445|139) say "File Sharing (SMB)" ;; 137|138) say "File Sharing name service (NetBIOS)" ;; 548) say "File Sharing (AFP, old)" ;;
        88) say "Kerberos (comes on with sharing)" ;; 631) say "printing (CUPS)" ;; 3031) say "Remote Apple Events" ;;
        5000|7000) say "AirPlay Receiver" ;; 5353) say "Bonjour" ;; 80|443|8080|8443) say "web server" ;; 21) say "FTP" ;; 23) say "telnet" ;; 69) say "TFTP" ;;
        25|587|465) say "mail (SMTP)" ;; 110|143|993|995) say "mail (POP/IMAP)" ;; 53) say "DNS" ;; 111|2049) say "NFS" ;; 3306) say "MySQL" ;; 5432) say "PostgreSQL" ;;
        389|636) say "LDAP (Open Directory)" ;; 311) say "Server admin (old macOS Server)" ;;
        *) say "" ;;
    esac
}
# Live connections to other machines: program|pid|account|remote address|remote port
conns() {
    lsof -nP +c 0 -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR > 1 {
        n = split($9, h, "->"); if (n < 2) next
        r = h[2]; p = r; sub(/.*:/, "", p); sub(/:[0-9]+$/, "", r); gsub(/[][]/, "", r)
        l = h[1]; lp = l; sub(/.*:/, "", lp)
        print $1 "|" $2 "|" $3 "|" r "|" p "|" lp}' | sort -u
}

# Is a launchd service loaded right now, and is it switched off for the next boot?
svc_loaded() { launchctl print "system/$1" >/dev/null 2>&1 && return 0; launchctl list 2>/dev/null | awk -v l="$1" '$3 == l {f = 1} END {exit !f}'; }
svc_disabled() { launchctl print-disabled system 2>/dev/null | grep -E -q "\"$1\" => (true|disabled)"; }
svc_off() {   # stop a system service now and keep it off after a reboot
    launchctl bootout "system/$1" 2>/dev/null || launchctl unload -w "$2" 2>/dev/null
    launchctl disable "system/$1" 2>/dev/null
}
svc_on() {
    launchctl enable "system/$1" 2>/dev/null
    launchctl bootstrap system "$2" 2>/dev/null || launchctl load -w "$2" 2>/dev/null
}
# The sharing services of a Mac: one line each, key|label|job file|plain name
SHARE_LIST='ssh|com.openssh.sshd|/System/Library/LaunchDaemons/ssh.plist|Remote Login (SSH), port 22
screen|com.apple.screensharing|/System/Library/LaunchDaemons/com.apple.screensharing.plist|Screen Sharing (VNC), port 5900
smb|com.apple.smbd|/System/Library/LaunchDaemons/com.apple.smbd.plist|File Sharing (SMB), port 445
afp|com.apple.AppleFileServer|/System/Library/LaunchDaemons/com.apple.AppleFileServer.plist|File Sharing (AFP, old), port 548
rae|com.apple.AEServer|/System/Library/LaunchDaemons/com.apple.eppc.plist|Remote Apple Events, port 3031
web|org.apache.httpd|/System/Library/LaunchDaemons/org.apache.httpd.plist|the built-in Apache web server, port 80
ftp|com.apple.ftpd|/System/Library/LaunchDaemons/ftp.plist|FTP server (old macOS), port 21
telnet|com.apple.telnetd|/System/Library/LaunchDaemons/telnet.plist|telnet server (old macOS), port 23
tftp|com.apple.tftpd|/System/Library/LaunchDaemons/tftp.plist|TFTP server, port 69
nfs|com.apple.nfsd|/System/Library/LaunchDaemons/com.apple.nfsd.plist|NFS file server, port 2049
mail|com.apple.postfix.master|/System/Library/LaunchDaemons/com.apple.postfix.master.plist|the built-in mail server (postfix), port 25
uucp|com.apple.uucp|/System/Library/LaunchDaemons/com.apple.uucp.plist|UUCP (very old file transfer)'
share_state() {   # share_state LABEL -> on / off. launchd keeps some jobs loaded that are not serving: those are checked by what runs.
    case "$1" in
        com.apple.nfsd) if pgrep -x nfsd >/dev/null 2>&1; then say on; else say off; fi ;;
        com.apple.postfix.master) if lsof -nP -iTCP:25 -sTCP:LISTEN 2>/dev/null | grep -q LISTEN; then say on; else say off; fi ;;
        org.apache.httpd) if pgrep -x httpd >/dev/null 2>&1; then say on; else say off; fi ;;
        *) if svc_loaded "$1"; then say on; else say off; fi ;;
    esac
}
attack_port() { case "$1" in 4444|4445|1337|31337|9001|6666|6667|8888|50050|40056|7443|5555|1234|12345) return 0 ;; esac; return 1; }
ard_on() { pgrep -x ARDAgent >/dev/null 2>&1; }
guest_on() { [ "$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null)" = 1 ]; }
autologin_user() { defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null; }
alf_on() { "$ALF" --getglobalstate 2>/dev/null | grep -q 'State = [12]'; }
pf_on() { pfctl -s info 2>/dev/null | grep -q '^Status: Enabled'; }
sip_on() { csrutil status 2>/dev/null | grep -q 'status: enabled'; }

# ---------------------------------------------------------------- macOS: snapshot
# One line per fact, each with a tag in front. Two snapshots are compared line by
# line, so anything red team adds, removes or changes shows up as a NEW or GONE line.
SHELLFILES='/etc/zshenv /etc/zprofile /etc/zshrc /etc/zlogin /etc/zlogout /etc/profile /etc/bashrc /etc/rc.common /etc/rc.local /etc/rc.shutdown.local /etc/launchd.conf /etc/ssh/sshrc /etc/paths /etc/synthetic.conf'
USERSHELLFILES='.zshenv .zprofile .zshrc .zlogin .zlogout .bash_profile .bashrc .bash_login .profile .bash_logout .ssh/rc .ssh/config'
shell_files() {
    for sf in $SHELLFILES /etc/paths.d/* /etc/bashrc_*; do [ -f "$sf" ] && say "$sf"; done
    homes | while IFS='|' read -r sf_u sf_h; do for sf in $USERSHELLFILES; do [ -f "$sf_h/$sf" ] && say "$sf_h/$sf"; done; done
}
key_files() {
    homes | while IFS='|' read -r kf_u kf_h; do
        for kf in "$kf_h/.ssh/authorized_keys" "$kf_h/.ssh/authorized_keys2"; do [ -f "$kf" ] && say "$kf_u|$kf"; done
    done | awk -F'|' '!seen[$2]++' 
}
cron_files() { for cf in /private/var/at/tabs/* /etc/crontab; do [ -f "$cf" ] && say "$cf"; done; }
at_jobs() { for aj in /private/var/at/jobs/*; do [ -f "$aj" ] && say "$aj"; done; }
periodic_files() { for pf in /etc/periodic/daily/* /etc/periodic/weekly/* /etc/periodic/monthly/* /usr/local/etc/periodic/*/* /etc/daily.local /etc/weekly.local /etc/monthly.local /etc/periodic.conf /etc/periodic.conf.local; do [ -f "$pf" ] && say "$pf"; done; }
PERIODIC_STD='110.clean-tmps 130.clean-msgs 140.clean-rwho 199.clean-fax 310.accounting 400.status-disks 410.status-mfs 420.status-network 430.status-rwho 999.local 320.whatis 199.rotate-fax 200.accounting 500.daily 500.weekly 500.monthly'
login_hooks() {
    for lh_k in LoginHook LogoutHook; do
        lh_v=$(defaults read /Library/Preferences/com.apple.loginwindow "$lh_k" 2>/dev/null)
        [ -n "$lh_v" ] && say "$lh_k (every user): $lh_v"
    done
    homes | while IFS='|' read -r lh_u lh_h; do
        for lh_k in LoginHook LogoutHook; do
            lh_v=$(defaults read "$lh_h/Library/Preferences/com.apple.loginwindow" "$lh_k" 2>/dev/null)
            [ -n "$lh_v" ] && say "$lh_k ($lh_u): $lh_v"
        done
    done
}
# Background items macOS 13 and later keeps track of: login items, agents and daemons.
# type|name|program or file|state
btm_items() {
    have sfltool || return 0
    [ "$VNUM" -ge 1300 ] || return 0
    tmo 20 sfltool dumpbtm 2>/dev/null | awk '
        function out() { if (id != "" || url != "" || exe != "") print typ "|" (name == "" ? id : name) "|" (exe != "" ? exe : url) "|" disp; name = id = url = exe = typ = disp = "" }
        /^ *#[0-9]+:$/ {out(); next}
        /^ *Name:/ {sub(/^ *Name: */, ""); if ($0 != "(null)") name = $0; next}
        /^ *Type:/ {sub(/^ *Type: */, ""); sub(/ *\(0x.*/, ""); typ = $0; next}
        /^ *Disposition:/ {disp = ($0 ~ /\[enabled/) ? "on" : "off"; next}
        /^ *Identifier:/ {sub(/^ *Identifier: */, ""); id = $0; next}
        /^ *URL:/ {sub(/^ *URL: */, ""); sub(/^file:\/\//, ""); if ($0 != "(null)") url = $0; next}
        /^ *Executable Path:/ {sub(/^ *Executable Path: */, ""); exe = $0; next}
        END {out()}' | grep -v '^developer|' | grep -v '^|' | sort -u
}
third_kexts() { { kmutil showloaded --list-only 2>/dev/null || kextstat -l 2>/dev/null; } | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^[a-zA-Z][a-zA-Z0-9_-]*\.[a-zA-Z0-9_.-]+$/ && $i !~ /^com\.apple\./) {print $i, $(i + 1); break}}' | sort -u; }
sys_exts() { have systemextensionsctl && tmo 10 systemextensionsctl list 2>/dev/null | awk 'NR > 1 && /\[/ {print}' | sed 's/^[*[:space:]]*//' ; }
profiles_list() {
    if [ "$VNUM" -ge 1013 ]; then tmo 15 profiles list -all 2>/dev/null; else tmo 15 profiles -P 2>/dev/null; fi | grep -i 'profileIdentifier' | sed 's/^.*profileIdentifier: *//' | sort -u
}
hosts_lines() { grep -v -E '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -v -E '^(127\.0\.0\.1|::1|fe80::1%lo0)[[:space:]]+localhost$|^255\.255\.255\.255[[:space:]]+broadcasthost$' | tr '\t' ' '; }
dns_servers() { scutil --dns 2>/dev/null | awk '/nameserver\[/ {print $3}' | sort -u | tr '\n' ' '; }
proxy_on() { scutil --proxy 2>/dev/null | grep -E '(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable) : 1' | sed 's/^ *//' | tr '\n' ' '; scutil --proxy 2>/dev/null | grep -E '(HTTPProxy|HTTPSProxy|SOCKSProxy|ProxyAutoConfigURLString) :' | sed 's/^ *//' | tr '\n' ' '; }
auth_plugins() { for ap in /Library/Security/SecurityAgentPlugins/* /Library/DirectoryServices/PlugIns/* /Library/ScriptingAdditions/* /Library/StartupItems/* /System/Library/StartupItems/*; do [ -e "$ap" ] && say "$ap"; done; }
login_mechs() { security authorizationdb read system.login.console 2>/dev/null | sed -n 's/^.*<string>\([^<]*:[^<]*\)<\/string>.*$/\1/p'; }
sshd_view() { tmo 10 sshd -T 2>/dev/null | grep -E -i '^(port|permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|authorizedkeysfile|authorizedkeyscommand|kbdinteractiveauthentication|challengeresponseauthentication|usepam|allowusers|allowgroups|denyusers|gatewayports|permittunnel|forcecommand|permituserenvironment|permituserrc|subsystem) '; }
# Files that run as root no matter who starts them (set-user-ID), outside the folders Apple protects.
# The hunt looks in the likely places, a few folders deep, so it stays fast. "deep" (the known-bugs
# choice) walks the whole data disk.
suid_files() {
    if [ "$1" = deep ]; then
        sf_r=/System/Volumes/Data; [ -d "$sf_r" ] || sf_r=/
        tmo 150 find "$sf_r" -xdev \( -path '*/Xcode*.app' -o -path '/System/Volumes/Data/System' -o -path '/System' -o -path '/usr/bin' -o -path '/usr/sbin' -o -path '/usr/libexec' -o -path '/bin' -o -path '/sbin' -o -path '*/Library/Developer' -o -path '/dev' \) -prune -o \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null | sed 's|^/System/Volumes/Data/|/|' | grep -v -E '^/(usr/(bin|sbin|libexec|lib)|bin|sbin|System)/|^/Library/Apple/' | first 80
        return 0
    fi
    {
        tmo 25 find /usr/local /opt/homebrew /opt/local /Library/PrivilegedHelperTools /Library/LaunchDaemons /Library/LaunchAgents /Library/Application\ Support /Users/Shared /private/tmp /private/var/tmp /private/var/root /Applications -maxdepth 4 -xdev \( -path '*/Xcode*.app' -o -path '*/node_modules' -o -path '*/Cellar' \) -prune -o \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null
        homes | cut -d'|' -f2 | grep -v -x -E '/var/root|/private/var/root' | while read -r sf_h; do
            tmo 15 find "$sf_h" -maxdepth 3 -xdev \( -path "$sf_h/Library" -o -path '*/node_modules' \) -prune -o \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null
        done
    } | grep -v -E '^/Library/Application Support/Apple/' | sort -u | first 60
}
# The same list for the snapshot and for the check that follows it: the search runs once per hunt.
suid_quick() {
    sq_c=$(T suid)
    if [ ! -f "$sq_c" ] || [ "$(mins_ago "$sq_c")" -ge 3 ]; then suid_files > "$sq_c" 2>/dev/null; fi
    cat "$sq_c" 2>/dev/null
}
# Commands in /usr/local/bin and Homebrew's folder that have the name of a system command.
# Those folders come FIRST in the search path, so such a file runs instead of the real one.
SHADOWNAMES='sudo su ssh sshd scp sftp login passwd ls ps netstat lsof cat who w last id ifconfig launchctl dscl security pfctl top kill killall find grep crontab defaults csrutil spctl codesign log sh open osascript sysadminctl dseditgroup chmod chown rm mv cp tar history env which whoami uname hostname date'
shadow_cmds() {
    for sc_d in /usr/local/bin /usr/local/sbin /opt/homebrew/bin /opt/homebrew/sbin /opt/local/bin; do
        [ -d "$sc_d" ] || continue
        for sc_n in $SHADOWNAMES; do [ -e "$sc_d/$sc_n" ] && say "$sc_d/$sc_n"; done
    done
}
# Helper programs that apps install to run as root.
helper_files() { for hp in /Library/PrivilegedHelperTools/*; do [ -f "$hp" ] && say "$hp"; done; }
# Rules in the packet filter that send traffic somewhere else (rdr, nat), and whether this Mac forwards packets.
pf_redirects() {
    pfctl -sn 2>/dev/null | grep -E '^(rdr|nat|binat) '
    pfctl -vsA 2>/dev/null | sed 's/^[[:space:]]*//' | grep . | while read -r pr_a; do
        pfctl -a "$pr_a" -sn 2>/dev/null | grep -E '^(rdr|nat|binat) ' | sed "s|^|[$pr_a] |"
    done
}
# Startup commands hidden in the settings of terminal apps and script tools, per person.
user_autoruns() {
    homes | while IFS='|' read -r ua_u ua_h; do
        for ua_f in "$ua_h/Library/Application Support/iTerm2/Scripts/AutoLaunch"/* "$ua_h/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt" "$ua_h/.hammerspoon/init.lua" "$ua_h/Library/Application Support/xbar/plugins"/* "$ua_h/Library/Scripts/Folder Action Scripts"/* "$ua_h/Library/Workflows/Applications/Folder Actions"/* "$ua_h/.config/fish/config.fish" "$ua_h/.ssh/environment" "$ua_h/.MacOSX/environment.plist" "$ua_h/.xinitrc" "$ua_h/.vimrc" "$ua_h/.gitconfig"; do
            [ -e "$ua_f" ] && say "$ua_u|$ua_f"
        done
        ua_c=$(defaults read "$ua_h/Library/Preferences/com.apple.Terminal" 2>/dev/null | grep -E 'CommandString *= *"?[^";]' | grep -v 'CommandString = "";' | sed 's/^ *//' | tr '\n' ' ')
        [ -n "$ua_c" ] && say "$ua_u|Terminal runs a command when a window opens: $ua_c"
    done
    for ua_f in "/Library/Scripts/Folder Action Scripts"/*; do [ -e "$ua_f" ] && say "all|$ua_f"; done
}
# Files and apps hidden with a file flag in the places people look at (Apple's own icon files and the Safari stub are normal).
hidden_flagged() {
    tmo 20 find /Applications /Users/Shared /Library/LaunchDaemons /Library/LaunchAgents /usr/local/bin -maxdepth 2 -flags +hidden 2>/dev/null | grep -v -E '/Icon.$|^/Applications/Safari\.app$|/\.localized$' | first 20
}
tcc_power() {   # programs macOS lets read every file, control the screen or keyboard: kind|program|database
    have sqlite3 || return 0
    { say "system|/Library/Application Support/com.apple.TCC/TCC.db"; homes | while IFS='|' read -r tc_u tc_h; do say "$tc_u|$tc_h/Library/Application Support/com.apple.TCC/TCC.db"; done; } | while IFS='|' read -r tc_w tc_f; do
        [ -r "$tc_f" ] || continue
        tc_q="select service, client from access where service in ('kTCCServiceSystemPolicyAllFiles','kTCCServiceAccessibility','kTCCServiceScreenCapture','kTCCServiceListenEvent','kTCCServicePostEvent','kTCCServiceDeveloperTool','kTCCServiceEndpointSecurityClient') and"
        { tmo 8 sqlite3 "file:$tc_f?mode=ro&immutable=1" "$tc_q auth_value = 2" 2>/dev/null || tmo 8 sqlite3 "$tc_f" "$tc_q allowed = 1" 2>/dev/null; } | sed 's/^kTCCService//' | sed "s/\$/|$tc_w/"
    done | sort -u
}

mac_snapshot() {
    users_table | awk -F'|' '$2 >= 500 || $2 == 0 || ($3 !~ /false$|nologin$|uucico$/ && $3 != "-") {print "ACCOUNT=" $1 " uid=" $2 " shell=" $3 " home=" $5 ($4 == 1 ? " HIDDEN" : "")}'
    admin_members | sed 's/^/ADMIN=/'
    for ms_g in wheel com.apple.access_ssh com.apple.access_screensharing com.apple.access_remote_ae _lpadmin _developer; do
        ms_m=$(dscl . -read "/Groups/$ms_g" GroupMembership 2>/dev/null | sed 's/^GroupMembership: *//')
        [ -n "$ms_m" ] && say "GROUP=$ms_g: $ms_m"
    done
    for ms_f in /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$ms_f" ] && grep -v -E '^[[:space:]]*(#|$)' "$ms_f" 2>/dev/null | grep -v -E '^Defaults[[:space:]]+(env_keep|env_reset|lecture_file)' | tr '\t' ' ' | sed "s|^|SUDO=$ms_f: |"
    done
    key_files | while IFS='|' read -r ms_u ms_f; do say "KEYS=$ms_f keys=$(grep -c -v -E '^[[:space:]]*(#|$)' "$ms_f" 2>/dev/null) $(short "$ms_f")"; done
    launch_files | while read -r ms_f; do
        plist_prog "$ms_f"; ms_x=''
        # the program too, when it is not in a folder Apple protects: a swapped program shows as a changed line
        case "$PROG" in /System/*|/usr/bin/*|/bin/*|/sbin/*|/usr/sbin/*|/usr/libexec/*|'') ;; /*) [ -f "$PROG" ] && ms_x=" program=$(short "$PROG")" ;; esac
        say "LAUNCHD=$ms_f $(short "$ms_f") runs: $ARGS$ms_x"
    done
    btm_items | awk -F'|' '{print "LOGINITEM=" $1 ": " $2 " -> " $3 " [" $4 "]"}'
    login_hooks | sed 's/^/HOOK=/'
    cron_files | while read -r ms_f; do grep -v -E '^[[:space:]]*(#|$)' "$ms_f" 2>/dev/null | sed "s|^|CRON=$ms_f: |"; done
    at_jobs | while read -r ms_f; do say "ATJOB=$ms_f $(short "$ms_f")"; done
    periodic_files | while read -r ms_f; do say "PERIODIC=$ms_f $(short "$ms_f")"; done
    for ms_f in /etc/emond.d/rules/*; do [ -f "$ms_f" ] && say "EVENTRULE=$ms_f $(short "$ms_f")"; done
    shell_files | while read -r ms_f; do say "SHELLFILE=$ms_f $(short "$ms_f")"; done
    for ms_f in /etc/pam.d/*; do [ -f "$ms_f" ] && say "PAM=$ms_f $(short "$ms_f")"; done
    auth_plugins | sed 's/^/PLUGIN=/'
    login_mechs | sed 's/^/LOGINSTEP=/'
    sshd_view | tr 'A-Z' 'a-z' | sed 's/^/SSHD=/'
    for ms_f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*; do [ -f "$ms_f" ] && say "SSHDFILE=$ms_f $(short "$ms_f")"; done
    # a port from the changing range (49152 and up) is written as "(high port)": it is a new number after every restart
    # listeners on this box only (127.0.0.1) are left out: Apple's own come and go all day. The listening check still shows them.
    listen_table | awk -F'|' '$2 !~ /^(127\.0\.0\.1|\[::1\]):/ {a = $2; p = a; sub(/.*:/, "", p); if (p + 0 >= 49152) {sub(/:[0-9]+$/, "", a); a = a ":(high port)"}; print "LISTEN=" $1 " " a " " $3}' | sort -u
    printf '%s\n' "$SHARE_LIST" | while IFS='|' read -r ms_k ms_l ms_p ms_n; do [ "$(share_state "$ms_l")" = on ] && say "SHARING=$ms_n"; done
    ard_on && say "SHARING=Remote Management (Apple Remote Desktop)"
    sharing -l 2>/dev/null | awk '/^name:/ {n = $0; sub(/^name:[[:space:]]*/, "", n)} /^path:/ {p = $0; sub(/^path:[[:space:]]*/, "", p); print "SHAREPOINT=" n " -> " p}'
    [ -s /etc/exports ] && grep -v -E '^[[:space:]]*(#|$)' /etc/exports | sed 's/^/SHAREPOINT=NFS export: /'
    guest_on && say "SETTING=guest account on"
    ms_a=$(autologin_user); [ -n "$ms_a" ] && say "SETTING=automatic login as $ms_a"
    say "SETTING=System Integrity Protection: $(csrutil status 2>/dev/null | sed 's/^.*status: *//')"
    say "SETTING=Gatekeeper: $(spctl --status 2>/dev/null | first 1)"
    say "SETTING=application firewall: $("$ALF" --getglobalstate 2>/dev/null | first 1)"
    if root_enabled; then say "SETTING=root account: HAS A PASSWORD"; else say "SETTING=root account: no password (normal)"; fi
    third_kexts | sed 's/^/KERNELEXT=/'
    sys_exts | sed 's/^/SYSTEMEXT=/'
    profiles_list | sed 's/^/PROFILE=/'
    say "TRUSTED=extra trusted certificates (admin): $(security dump-trust-settings -d 2>/dev/null | grep -c '^Cert [0-9]')"
    hosts_lines | sed 's/^/HOSTS=/'
    say "DNS=$(dns_servers)"
    ms_p=$(proxy_on); [ -n "$ms_p" ] && say "PROXY=$ms_p"
    for ms_f in /etc/resolver/*; do [ -f "$ms_f" ] && say "DNS=extra resolver file $ms_f $(short "$ms_f")"; done
    for ms_f in /Applications/* /Applications/Utilities/*; do [ -e "$ms_f" ] && say "APP=$ms_f"; done
    tcc_power | sed 's/^/POWER=/'
    [ -f /etc/pf.conf ] && say "FIREWALLFILE=/etc/pf.conf $(short /etc/pf.conf)"
    for ms_f in /etc/pf.anchors/*; do [ -f "$ms_f" ] && say "FIREWALLFILE=$ms_f $(short "$ms_f")"; done
    pf_redirects | sed 's/^/REDIRECT=/'
    say "SETTING=packet forwarding (this Mac passes traffic on for others): $(sysctl -n net.inet.ip.forwarding 2>/dev/null)"
    rm -f "$(T suid)"
    suid_quick | while read -r ms_f; do say "SETUID=$ms_f $(fowner "$ms_f") $(short "$ms_f")"; done
    shadow_cmds | while read -r ms_f; do say "LOOKALIKE=$ms_f $(short "$ms_f")"; done
    helper_files | while read -r ms_f; do say "HELPER=$ms_f $(short "$ms_f")"; done
    user_autoruns | while IFS='|' read -r ms_u ms_f; do if [ -f "$ms_f" ]; then say "AUTORUN=$ms_u: $ms_f $(short "$ms_f")"; else say "AUTORUN=$ms_u: $ms_f"; fi; done
    hidden_flagged | sed 's/^/HIDDEN=/'
    for ms_f in /etc/sudo.conf /etc/security/audit_warn /etc/auto_master /etc/ssh/ssh_config /etc/nfs.conf /etc/exports; do [ -f "$ms_f" ] && say "SYSFILE=$ms_f $(short "$ms_f")"; done
    dscl . -list /Users naprivs 2>/dev/null | awk '{print "REMOTECONTROL=" $1 " (Remote Management rights " $2 ")"}'
}
TAGMAP='ACCOUNT=account|ADMIN=admin (member of the admin group)|GROUP=members of a powerful group|SUDO=sudo rule|KEYS=SSH key file|LAUNCHD=launchd job (starts by itself)|LOGINITEM=login or background item|HOOK=login/logout hook|CRON=cron job|ATJOB=at job|PERIODIC=periodic script|EVENTRULE=emond rule|SHELLFILE=shell startup file|PAM=login rule file (PAM)|PLUGIN=login or system plug-in|LOGINSTEP=step in the login process|SSHD=SSH server setting|SSHDFILE=SSH server config file|LISTEN=listening port|SHARING=sharing service that is on|SHAREPOINT=shared folder|SETTING=security setting|KERNELEXT=kernel extension|SYSTEMEXT=system extension|PROFILE=configuration profile|TRUSTED=trusted certificates|HOSTS=/etc/hosts line|DNS=DNS server|PROXY=proxy setting|APP=application|POWER=program with special access (full disk, screen, keyboard)|FIREWALLFILE=packet filter config|REDIRECT=traffic redirect in the packet filter|SETUID=file that runs as root for anyone (set-user-ID)|LOOKALIKE=command with a system name in a folder that is searched first|HELPER=helper program that runs as root|AUTORUN=startup command or script of a person|SYSFILE=system config file|REMOTECONTROL=account allowed to control this Mac with Remote Management|HIDDEN=file or app hidden with a file flag'
tag_name() { printf '%s\n' "$TAGMAP" | tr '|' '\n' | awk -F= -v t="$1" '$1 == t {print $2; f = 1} END {if (!f) print t}'; }
show_diff() {   # show_diff OLD NEW : what was added and what is gone, grouped by kind
    sd=$(T sd)
    comm -13 "$1" "$2" > "$sd.new" 2>/dev/null; comm -23 "$1" "$2" > "$sd.gone" 2>/dev/null
    if [ ! -s "$sd.new" ] && [ ! -s "$sd.gone" ]; then say "  nothing changed"; rm -f "$sd.new" "$sd.gone"; return 1; fi
    for sd_t in $(cat "$sd.new" "$sd.gone" | cut -d= -f1 | sort -u); do
        say "  $(tag_name "$sd_t"):"
        grep "^$sd_t=" "$sd.new" | cut -d= -f2- | sanitize | sed 's/^/    NEW:  /'
        grep "^$sd_t=" "$sd.gone" | cut -d= -f2- | sanitize | sed 's/^/    GONE: /'
    done
    rm -f "$sd.new" "$sd.gone"
    return 0
}
take_snapshot() {   # take_snapshot FILE
    if [ "$OS" = mac ]; then mac_snapshot; else cros_snapshot; fi 2>/dev/null | sort -u > "$1"
    chmod 600 "$1"
}

# ---------------------------------------------------------------- macOS: the checks
chk_self() {
    sec self "This script's own tools: can they be trusted?"
    cs_bad=0
    if sip_on; then ok "System Integrity Protection is on, so the system's own tools cannot be swapped"
    else
        say "  System Integrity Protection is OFF: system files can be changed. Checking the tools this script uses..."
        for cs_t in /bin/ps /bin/ls /bin/sh /usr/sbin/lsof /usr/bin/dscl /bin/launchctl /usr/sbin/netstat /usr/bin/find /usr/bin/grep /usr/bin/awk /usr/bin/sed /usr/bin/sudo /usr/sbin/sshd /usr/bin/login /usr/bin/su /usr/bin/codesign /sbin/pfctl; do
            [ -e "$cs_t" ] || continue
            cs_s=$(sig_of "$cs_t")
            [ "$cs_s" = apple ] || { say "  !! $cs_t is not Apple's file any more: $cs_s"; cs_bad=1; }
        done
        [ "$cs_bad" = 0 ] && ok "every tool checked is still Apple's signed file"
    fi
    if [ "$cs_bad" = 1 ]; then flag; nxt "do not trust this box's own tools. Tell your lead: the files above were replaced."; fi
    return 0
}

chk_accounts() {
    sec accounts "Accounts: root-level, hidden, and accounts that should not log in"
    ca=$(T ca); users_table > "$ca"; ca_f=0
    awk -F'|' '$2 == 0 && $1 != "root" {print $1}' "$ca" | while read -r ca_u; do say "  !! $ca_u has UID 0: it IS root, under another name"; done
    [ -n "$(awk -F'|' '$2 == 0 && $1 != "root"' "$ca")" ] && { ca_f=1; say "       (with two UID 0 accounts, ls, ps and lsof may show root's files and programs under the other name)"; }
    ca_l=$(awk -F'|' '$2 > 0 && $2 < 500 && $1 !~ /^_/ && $1 != "daemon" && $1 != "nobody" {print $1 " (UID " $2 ")"}' "$ca")
    [ -n "$ca_l" ] && { ca_f=1; printf '%s\n' "$ca_l" | sed 's/^/  !! UID under 500, so macOS hides it from the login window and from Users \& Groups: /'; }
    ca_l=$(awk -F'|' '$4 == 1 && $2 >= 500 {print $1}' "$ca")
    [ -n "$ca_l" ] && { ca_f=1; printf '%s\n' "$ca_l" | sed 's/^/  !! marked hidden (IsHidden): /'; }
    ca_l=$(awk -F'|' '($1 ~ /^_/ || $1 == "daemon" || $1 == "nobody") && $1 != "_mbsetupuser" && $3 !~ /false$|nologin$|uucico$/ && $3 != "-" {print $1 " has the shell " $3}' "$ca")
    [ -n "$ca_l" ] && { ca_f=1; printf '%s\n' "$ca_l" | sed 's/^/  !! service account that can log in: /'; }
    ca_l=$(awk -F'|' '$2 >= 500 && $1 !~ /^_/ && $5 !~ /^\/Users\// && $5 != "" && $5 != "/var/empty" {print $1 " lives in " $5}' "$ca")
    [ -n "$ca_l" ] && { ca_f=1; printf '%s\n' "$ca_l" | sed 's/^/  !! home folder outside \/Users: /'; }
    if root_enabled; then say "  !! the root account has a password, so root can log in directly. On a Mac it normally has none."; ca_f=1; fi
    guest_on && { say "  !! the Guest account is on: anyone can log in with no password"; ca_f=1; }
    ca_a=$(autologin_user)
    [ -n "$ca_a" ] && { say "  !! automatic login is on for $ca_a: the Mac logs in by itself at boot, and its password sits in /etc/kcpassword, barely hidden"; ca_f=1; }
    dscl . -list /Users hint 2>/dev/null | awk 'NF > 1 {print "  password hint set for " $1 " (anyone at the login window can read it)"}'
    if pwpolicy -getaccountpolicies 2>/dev/null | grep -q -i -E 'MaximumFailedAuthentications|maxFailedLoginAttempts'; then
        say "  (skipped the empty-password test: this box locks accounts after failed logins)"
    else
        for ca_u in $(people); do
            account_off "$ca_u" && continue
            if dscl . -authonly "$ca_u" "" >/dev/null 2>&1; then say "  !! $ca_u has an EMPTY password"; ca_f=1; fi
        done
    fi
    say "  People who can log in (UID 500 and up):"
    for ca_u in $(people); do
        ca_x=''; account_off "$ca_u" && ca_x=' [locked]'
        awk -F'|' -v u="$ca_u" -v x="$ca_x" '$1 == u {print "    " $1 "  UID " $2 "  " $3 "  " $5 x}' "$ca"
    done
    rm -f "$ca"
    if [ "$ca_f" = 1 ]; then flag; nxt "check each !! line against the account list in your packet. Lock or fix one: menu choice 11 (Users)."
    else ok "no extra root, hidden or service account that can log in"; fi
}

chk_admins() {
    sec admins "Admins: every account that can become root with sudo"
    cd_f=0
    for cd_u in $(admin_members); do
        case "$cd_u" in
            root) say "    root" ;;
            _*|daemon|nobody) say "  !! $cd_u is a service account, and it is in the admin group"; cd_f=1 ;;
            *) cd_x=''; account_off "$cd_u" && cd_x=' [locked]'; say "    $cd_u$cd_x" ;;
        esac
    done
    cd_g=$(dscl . -read /Groups/admin NestedGroups 2>/dev/null | sed 's/^NestedGroups: *//')
    case "$cd_g" in ''|*'No such key'*) ;; *) say "  !! another group is nested inside admin ($cd_g): its members are admins too"; cd_f=1 ;; esac
    cd_d=$(dsconfigad -show 2>/dev/null | grep -i 'Allowed admin groups' | sed 's/^.*= *//')
    [ -n "$cd_d" ] && [ "$cd_d" != "not set" ] && say "  Domain groups that are admins of this Mac: $cd_d   (if the domain falls, this Mac falls)"
    if [ "$cd_f" = 1 ]; then flag; nxt "remove it: dseditgroup -o edit -d <name> -t user admin   (or menu choice 11)"
    else say "  Every name above can run any command as root. The hunt shows a NEW line when one is added."; fi
}

chk_sudo() {
    sec sudo "sudo rules: who may run commands as root, and how"
    cu_f=0
    for cu_s in /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$cu_s" ] || continue
        cu_o=$(fown "$cu_s")
        case "$cu_o" in 0\ -r--r-----*|0\ -r--------*|0\ -rw-r-----*|0\ -rw-------*|0\ -r--r--r--*) ;; *) say "  !! $cu_s is \"$(fowner "$cu_s")\": it must belong to root and not be writable by others"; cu_f=1 ;; esac
        grep -n -v -E '^[[:space:]]*(#|$)' "$cu_s" 2>/dev/null | grep -E -i 'NOPASSWD|!authenticate|timestamp_timeout[[:space:]]*=[[:space:]]*-|!tty_tickets|env_keep.*(DYLD|LD_)|!env_reset|!requiretty' | sanitize | sed "s|^|  !! $cu_s line |" | grep . && cu_f=1
        grep -v -E '^[[:space:]]*(#|$|Defaults|root[[:space:]]|%admin[[:space:]]|%wheel[[:space:]]|[A-Za-z_]+_Alias)' "$cu_s" 2>/dev/null | grep -v -E -i 'NOPASSWD|!authenticate' | sanitize | sed "s|^|  extra rule in $cu_s: |"
    done
    if [ "$cu_f" = 1 ]; then flag; nxt "NOPASSWD means sudo with no password for that account. Remove the line with: visudo -f <file>   (never edit sudoers with a plain editor)"
    else ok "only the standard rules (root and the admin group, with a password)"; fi
}

chk_keys() {
    sec keys "SSH keys: logins that need no password"
    ck_n=0; ck_f=0
    ck_l=$(T ck); key_files > "$ck_l"
    while IFS='|' read -r ck_u ck_k; do
        ck_n=$((ck_n + 1))
        ck_c=$(grep -c -v -E '^[[:space:]]*(#|$)' "$ck_k" 2>/dev/null)
        say "  $ck_k: $ck_c key(s), file belongs to $(fowner "$ck_k")"
        grep -v -E '^[[:space:]]*(#|$)' "$ck_k" 2>/dev/null | awk '{c = $NF; if (NF < 3) c = "(no name on this key)"; o = ""; if ($1 !~ /^(ssh-|ecdsa-|sk-)/) o = "  OPTIONS: " $1; print "      " c o}' | cut -c1-150 | sanitize
        [ "$ck_u" = root ] && [ "$ck_c" -gt 0 ] && { say "  !! root can be logged into with a key"; ck_f=1; }
        grep -q -E '(^|,)command=' "$ck_k" 2>/dev/null && { say "  !! a key in $ck_k runs a fixed command at login (command=...)"; ck_f=1; }
    done < "$ck_l"
    rm -f "$ck_l"
    [ -f /etc/ssh/sshrc ] && { say "  !! /etc/ssh/sshrc exists: it runs at every SSH login"; ck_f=1; }
    homes | while IFS='|' read -r ck_u ck_h; do [ -f "$ck_h/.ssh/rc" ] && say "  !! $ck_h/.ssh/rc exists: it runs every time $ck_u logs in over SSH"; done
    [ "$ck_n" = 0 ] && ok "no authorized_keys file in any home folder"
    if [ "$ck_f" = 1 ]; then flag; fi
    [ "$ck_n" -gt 0 ] && nxt "a key your team does not know is a way back in that survives every password change. Remove its line from the file."
    return 0
}

chk_sshd() {
    sec sshd "SSH server (Remote Login): the settings it really uses"
    if [ "$(share_state com.openssh.sshd)" = on ]; then say "  Remote Login is ON."; else say "  Remote Login is off."; fi
    cs_v=$(T cs); sshd_view > "$cs_v" 2>/dev/null
    if [ ! -s "$cs_v" ]; then say "  (sshd -T gave nothing: the config may have an error. Test it: sshd -t)"; rm -f "$cs_v"; return 0; fi
    cs_f=0
    grep -i -E '^permitrootlogin yes' "$cs_v" >/dev/null && { say "  !! PermitRootLogin yes: root may log in with a password"; cs_f=1; }
    grep -i -E '^permitemptypasswords yes' "$cs_v" >/dev/null && { say "  !! PermitEmptyPasswords yes: accounts with no password may log in"; cs_f=1; }
    cs_a=$(awk 'tolower($1) == "authorizedkeysfile" {$1 = ""; print}' "$cs_v" | sed 's/^ *//')
    case "$cs_a" in ''|'.ssh/authorized_keys'|'.ssh/authorized_keys .ssh/authorized_keys2') ;; *) say "  !! AuthorizedKeysFile is $cs_a: keys are read from a place the key check above does not look"; cs_f=1 ;; esac
    cs_a=$(awk 'tolower($1) == "authorizedkeyscommand" {print $2}' "$cs_v")
    case "$cs_a" in ''|none) ;; *) say "  !! AuthorizedKeysCommand $cs_a: a program decides which keys are accepted"; cs_f=1 ;; esac
    grep -i -E '^(gatewayports yes|permituserenvironment yes|permittunnel yes)' "$cs_v" | sed 's/^/  !! /' | grep . && cs_f=1
    for cs_c in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*; do
        [ -f "$cs_c" ] && grep -n -i -E '^[[:space:]]*(match|forcecommand|authorizedkeys|acceptenv|setenv)[[:space:]]' "$cs_c" 2>/dev/null | grep -v -i 'AcceptEnv LANG LC_\*' | sanitize | sed "s|^|  look at $cs_c line |"
    done
    sed 's/^/    /' "$cs_v" | first 12
    cs_g=$(dscl . -read /Groups/com.apple.access_ssh GroupMembership 2>/dev/null | sed 's/^GroupMembership: *//')
    if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then say "  Only these may use SSH (group com.apple.access_ssh): ${cs_g:-members of a nested group, see System Settings > Sharing > Remote Login}"
    else say "  Every account may use SSH (no com.apple.access_ssh group)."; fi
    rm -f "$cs_v"
    if [ "$cs_f" = 1 ]; then flag; nxt "fix the line in /etc/ssh/sshd_config or /etc/ssh/sshd_config.d, test with sshd -t, then: launchctl kickstart -k system/com.openssh.sshd"
    else ok "no dangerous SSH server setting"; fi
}

# Lines from the system log for one question. macOS 10.12 and later keep the log in a
# database (the "log" command); older ones in /var/log/system.log.
log_lines() {   # log_lines MINUTES 'predicate' 'grep pattern for old systems'
    if have log && [ "$VNUM" -ge 1012 ]; then
        tmo 40 log show --last "${1}m" --style compact --predicate "$2" 2>/dev/null | grep -v -E '^(Timestamp|Filtering|Skipping|=====)' | grep .
    else
        grep -h -E "$3" /var/log/system.log /var/log/secure.log 2>/dev/null
    fi
}
SSH_PRED='(process BEGINSWITH "sshd") AND (eventMessage CONTAINS "Accepted " OR eventMessage CONTAINS "Failed password" OR eventMessage CONTAINS "Invalid user" OR eventMessage CONTAINS "authentication error" OR eventMessage CONTAINS "Postponed")'
VNC_PRED='(process == "screensharingd") AND (eventMessage CONTAINS "Authentication")'
chk_logins() {
    sec logins "Logins: who is on this box, and who got in"
    cl_f=0
    say "  Logged in now:"
    who 2>/dev/null | ind | sed 's/^/  /'
    say "  Last logins:"
    last 2>/dev/null | grep -v -E '^(reboot|shutdown|wtmp|$)' | first 8 | ind | sed 's/^/  /'
    cl_m=${1:-60}
    cl_t=$(T cl)
    log_lines "$cl_m" "$SSH_PRED" 'sshd.*(Accepted|Failed password|Invalid user)' > "$cl_t"
    log_lines "$cl_m" "$VNC_PRED" 'screensharingd.*Authentication' >> "$cl_t"
    cl_a=$(grep -c 'Accepted ' "$cl_t"); cl_b=$(grep -c -E 'Failed password|Invalid user|authentication error|FAILED' "$cl_t")
    say "  SSH and Screen Sharing in the last $cl_m minutes: $cl_a accepted, $cl_b failed"
    grep -E 'Accepted |SUCCEEDED' "$cl_t" | sed 's/^.*sshd[^:]*: *//; s/^.*screensharingd[^:]*: */screen sharing: /' | sort | uniq -c | sort -rn | first 8 | ind | sed 's/^/  /'
    for cl_i in $(grep -E 'Accepted |SUCCEEDED' "$cl_t" | grep -E -o '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u); do
        outside "$cl_i" && { say "  !! a login came from $cl_i, which is outside your networks ($OURNETS)"; cl_f=1; }
    done
    if [ "$cl_b" -ge 10 ]; then
        say "  !! $cl_b failed logins: someone is guessing passwords. Top sources:"
        grep -E 'Failed password|Invalid user|FAILED' "$cl_t" | grep -E -o '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | first 5 | sed 's/^/      /'
        cl_f=1
    fi
    rm -f "$cl_t"
    if [ "$cl_f" = 1 ]; then flag; nxt "trace the address (menu choice 4), then block it (8) unless it is protected. Kick a session: choice 13."; fi
    return 0
}

chk_launchd() {
    sec launchd "launchd jobs: programs that start by themselves (the main way to stay on a Mac)"
    cx_n=0; cx_b=0
    cx_l=$(T cx); launch_files > "$cx_l"
    while read -r cx_p; do
        cx_n=$((cx_n + 1))
        plist_prog "$cx_p"
        judge "$PROG" "$ARGS" "$cx_p"
        if [ -n "$WHY" ]; then
            cx_b=$((cx_b + 1))
            say "  !! $cx_p" | sanitize
            say "       runs: $(if [ -n "$ARGS" ]; then printf '%s' "$ARGS" | cut -c1-160; else say '(the file names no program)'; fi)" | sanitize
            say "       why:  $WHY"
        fi
    done < "$cx_l"
    rm -f "$cx_l"
    say "  $cx_n job file(s) outside /System, $cx_b to look at. All of them: ls -la /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents"
    # A job can be loaded straight from a file that is then deleted. Loaded jobs that are not Apple's:
    cx_o=0
    for cx_j in $(launchctl list 2>/dev/null | awk 'NR > 1 && $3 !~ /^com\.apple\./ && $3 !~ /^application\./ && $3 !~ /^\[0x/ {print $3}'); do
        cx_f=$(launchctl print "system/$cx_j" 2>/dev/null | awk '$1 == "path" && $2 == "=" {$1 = ""; $2 = ""; sub(/^ */, ""); print; exit}')
        case "$cx_f" in
            '') ;;
            /Library/LaunchDaemons/*|/Library/LaunchAgents/*|/System/*) [ -e "$cx_f" ] || { say "  !! loaded job $cx_j: its file $cx_f is gone from disk (it keeps running until reboot)" | sanitize; cx_o=1; } ;;
            *) say "  !! loaded job $cx_j was started from $cx_f, not from a LaunchDaemons folder" | sanitize; cx_o=1 ;;
        esac
    done
    if [ "$cx_b" -gt 0 ] || [ "$cx_o" = 1 ]; then
        flag
        nxt "save it first (menu choice 5), then stop it: launchctl bootout system <file>   (a user's agent: launchctl bootout gui/<uid> <file>)"
        say "        then move the file into the vault instead of deleting it. Unsure? Ask your lead: some real software is unsigned."
    else ok "no job runs from a temporary or hidden folder, downloads something, or is unsigned"; fi
}

chk_items() {
    sec items "Other ways to start at login or on a timer: login items, hooks, cron, at, periodic, old boot scripts"
    ci_f=0
    ci_t=$(T ci); btm_items > "$ci_t"
    if [ -s "$ci_t" ]; then
        say "  Background and login items macOS knows (System Settings > General > Login Items): $(grep -c . "$ci_t")"
        while IFS='|' read -r ci_k ci_n ci_p ci_s; do
            case "$ci_p" in '') continue ;; esac
            if odd_path "$ci_p"; then say "  !! $ci_k \"$ci_n\" runs from $ci_p ($ci_s)" | sanitize; ci_f=1; fi
        done < "$ci_t"
        grep -i -E 'login item|^app' "$ci_t" | awk -F'|' '{print "    " $1 ": " $2 "  " $3 "  [" $4 "]"}' | first 12 | sanitize
    elif [ "$VNUM" -lt 1300 ]; then
        say "  Login items on this older macOS: System Preferences > Users & Groups > Login Items (per account)."
    fi
    rm -f "$ci_t"
    ci_h=$(login_hooks)
    [ -n "$ci_h" ] && { printf '%s\n' "$ci_h" | sanitize | sed 's/^/  !! /'; say "       a hook runs a script as root at every login or logout"; ci_f=1; }
    cron_files | while read -r ci_c; do
        grep -v -E '^[[:space:]]*(#|$)' "$ci_c" 2>/dev/null | sanitize | sed "s|^|  cron ($ci_c): |"
    done > "$ci_t"
    if [ -s "$ci_t" ]; then
        cat "$ci_t"
        if grep -E -i 'curl |wget |/dev/tcp/|base64|nc -|osascript|python.* -c|/tmp/|/Users/Shared/|\| *(ba|z)?sh' "$ci_t" >/dev/null; then say "  !! a cron job above downloads something, opens a shell or runs from a temporary folder"; ci_f=1; fi
    fi
    rm -f "$ci_t"
    ci_a=$(at_jobs)
    [ -n "$ci_a" ] && { printf '%s\n' "$ci_a" | sed 's/^/  !! waiting at job: /'; say "       see what it will run: at -c <job number from atq>"; ci_f=1; }
    for ci_p in $(periodic_files); do
        ci_b=${ci_p##*/}
        case " $PERIODIC_STD " in *" $ci_b "*) ;; *) say "  !! periodic script that is not one of Apple's: $ci_p" | sanitize; ci_f=1 ;; esac
    done
    for ci_p in /etc/rc.local /etc/rc.shutdown.local /etc/launchd.conf /etc/daily.local /etc/weekly.local /etc/monthly.local; do
        [ -f "$ci_p" ] && { say "  !! $ci_p exists (old-style boot script; a normal Mac has none)"; ci_f=1; }
    done
    for ci_p in /Library/StartupItems/* /System/Library/StartupItems/*; do [ -e "$ci_p" ] && { say "  !! old-style startup item: $ci_p" | sanitize; ci_f=1; }; done
    for ci_p in /etc/emond.d/rules/*; do
        [ -f "$ci_p" ] || continue
        case "$ci_p" in */SampleRules.plist) ;; *) say "  !! emond rule (runs a command on a system event): $ci_p" | sanitize; ci_f=1 ;; esac
    done
    if [ "$ci_f" = 1 ]; then flag; nxt "save the file (choice 5), then remove the entry: crontab -e -u <user>, atrm <job>, or move the file into the vault."
    else ok "no hook, at job, odd cron line or old-style boot script"; fi
}

SHELLBAD='curl |wget |/dev/tcp/|base64 |nc -|ncat |osascript|python[0-9.]* -c|perl -e|ruby -e|mkfifo|DYLD_INSERT|alias +(sudo|su|ssh|passwd|ls|ps|netstat|lsof|who)=|^[[:space:]]*(function +)?(sudo|su|ssh|passwd) *\(\)|PROMPT_COMMAND=|trap .* DEBUG|preexec *\(\)|precmd *\(\)|HISTFILE=/dev/null|unset +HISTFILE|HISTSIZE=0|/tmp/|/Users/Shared/'
# The suspicious lines of one shell startup file, with line numbers. A plain "alias ls='ls -G'"
# (the command aliased to itself with options, nothing chained after it) is normal and is left out.
shellbad_lines() {
    grep -n -E -i "$SHELLBAD" "$1" 2>/dev/null | grep -v -E '^[0-9]+:[[:space:]]*#' | grep -v "^[0-9]*:[[:space:]]*alias  *\([a-zA-Z]*\)=['\"]\{0,1\}\1[ '\"][^;|&\$\`]*\$"
}
chk_shellinit() {
    sec shellinit "Shell startup files: commands that run every time someone opens a terminal"
    cz_f=0
    cz_l=$(T cz); shell_files > "$cz_l"
    while read -r cz_p; do
        cz_h=$(shellbad_lines "$cz_p" | first 5)
        case "$cz_p" in /etc/bashrc_Apple_Terminal|/etc/zshrc_Apple_Terminal) cz_h=$(printf '%s\n' "$cz_h" | grep -v -E 'PROMPT_COMMAND=|precmd|preexec|update_terminal_cwd' | grep .) ;; esac
        [ -n "$cz_h" ] || continue
        cz_f=1
        say "  !! $cz_p:" | sanitize
        printf '%s\n' "$cz_h" | cut -c1-170 | sanitize | sed 's/^/       line /'
    done < "$cz_l"
    rm -f "$cz_l"
    homes | while IFS='|' read -r cz_u cz_h; do
        for cz_p in "$cz_h/.zsh_history" "$cz_h/.bash_history" "$cz_h/.zsh_sessions"; do
            [ -L "$cz_p" ] && say "  !! $cz_p is a link to $(readlink "$cz_p"): that account's command history is being thrown away"
        done
    done
    if [ "$cz_f" = 1 ]; then flag; nxt "read the lines. An alias or function named sudo can steal the password you type. Remove lines your team did not add."
    else ok "no download, alias trick or history switch in the shell startup files"; fi
}

PAM_STD='pam_aks pam_deny pam_env pam_group pam_krb5 pam_launchd pam_localauthentication pam_mount pam_nologin pam_ntlm pam_opendirectory pam_permit pam_rootok pam_sacl pam_self pam_smartcard pam_tid pam_uwtmp pam_securityserver pam_serialnumber pam_afpmount pam_netinfo pam_unix pam_wheel pam_reattach pam_watchid'
MECH_STD='builtin loginwindow PKINITMechanism HomeDirMechanism MCXMechanism CryptoTokenKit PSSOAuthPlugin KerberosAgent RestartAuthorization loginKC'
chk_auth() {
    sec auth "Login rules: PAM files, login plug-ins and the authorization database"
    cp_f=0
    for cp_p in /etc/pam.d/*; do
        [ -f "$cp_p" ] || continue
        grep -v -E '^[[:space:]]*(#|$)' "$cp_p" 2>/dev/null | while read -r cp_t cp_c cp_m cp_r; do
            case "$cp_c" in include) continue ;; esac
            cp_b=${cp_m##*/}; cp_b=${cp_b%.so*}
            case "$cp_m" in */*) say "  !! $cp_p loads a module by full path: $cp_m" ;; esac
            case " $PAM_STD " in *" $cp_b "*) ;; *) say "  !! $cp_p uses a module that is not one of Apple's: $cp_m" ;; esac
            if [ "$cp_t" = auth ] && [ "$cp_b" = pam_permit ] && [ "${cp_p##*/}" != passwd ]; then say "  !! $cp_p: \"auth ... pam_permit\" lets anyone through with no password"; fi
            if [ "$cp_t" = auth ] && [ "$cp_b" = pam_rootok ] && [ "${cp_p##*/}" != su ]; then say "  !! $cp_p: pam_rootok in auth (normal only in su)"; fi
        done
    done > "$(T cp)"
    if [ -s "$(T cp)" ]; then sanitize < "$(T cp)"; cp_f=1; fi
    rm -f "$(T cp)"
    for cp_p in /Library/Security/SecurityAgentPlugins/* /Library/DirectoryServices/PlugIns/*; do
        [ -e "$cp_p" ] && { say "  !! plug-in that takes part in every login: $cp_p ($(sig_of "$cp_p"))" | sanitize; cp_f=1; }
    done
    for cp_m in $(login_mechs | cut -d: -f1 | sort -u); do
        case " $MECH_STD " in *" $cp_m "*) ;; *) say "  !! the login process calls a plug-in that is not Apple's: $cp_m   (security authorizationdb read system.login.console)" | sanitize; cp_f=1 ;; esac
    done
    for cp_r in system.privilege.admin system.preferences system.login.screensaver system.install.apple-software; do
        cp_x=$(security authorizationdb read "$cp_r" 2>/dev/null)
        printf '%s\n' "$cp_x" | awk '/<key>class<\/key>/ {getline; if ($0 ~ />allow</) f = 1} /<key>rule<\/key>/ {getline; getline; if ($0 ~ />allow</) f = 1} END {exit !f}' && { say "  !! the right $cp_r is set to \"allow\": it no longer asks for an admin password"; cp_f=1; }
    done
    if [ "$cp_f" = 1 ]; then flag; nxt "compare with the start-of-game backup (menu choice 17 restores a file). A changed PAM file can let anyone in."
    else ok "PAM files use only Apple's modules, no extra login plug-in, key rights still ask for a password"; fi
}

chk_system() {
    sec system "System protections: SIP, Gatekeeper, kernel and system extensions, profiles"
    cy_f=0
    cy_s=$(csrutil status 2>/dev/null | sed 's/^.*status: *//')
    say "  System Integrity Protection: ${cy_s:-unknown}"
    sip_on || { say "  !! SIP is not fully on: system files and other programs' memory are not protected. It can only be turned on from Recovery (csrutil enable)."; cy_f=1; }
    cy_s=$(spctl --status 2>/dev/null | first 1)
    say "  Gatekeeper: ${cy_s:-unknown}"
    case "$cy_s" in *disabled*) say "  !! Gatekeeper is off: downloaded programs run with no check. Turn on: spctl --global-enable (older macOS: spctl --master-enable)"; cy_f=1 ;; esac
    cy_s=$(nvram boot-args 2>/dev/null | sed 's/^boot-args[[:space:]]*//')
    case "$cy_s" in *amfi*|*cs_enforcement_disable*|*-no_compat_check*) say "  !! boot arguments weaken code signing: $cy_s" | sanitize; cy_f=1 ;; esac
    cy_k=$(third_kexts)
    [ -n "$cy_k" ] && { say "  Kernel extensions that are not Apple's (they run inside the kernel):"; printf '%s\n' "$cy_k" | ind | sed 's/^/  /'; }
    cy_k=$(sys_exts)
    [ -n "$cy_k" ] && { say "  System extensions:"; printf '%s\n' "$cy_k" | cut -c1-150 | ind | sed 's/^/  /'; }
    cy_k=$(profiles_list)
    [ -n "$cy_k" ] && { say "  Configuration profiles (a profile can set a proxy, trust a certificate or allow remote control):"; printf '%s\n' "$cy_k" | ind | sed 's/^/  /'; }
    cy_n=$(security dump-trust-settings -d 2>/dev/null | grep -c '^Cert [0-9]')
    [ "${cy_n:-0}" -gt 0 ] && say "  Extra trusted certificates set by an admin: $cy_n   (security dump-trust-settings -d). A planted one lets red team read HTTPS."
    if [ "$cy_f" = 1 ]; then flag; nxt "tell your lead. The hunt shows a NEW line when an extension, profile or certificate is added."
    else ok "SIP and Gatekeeper are on"; fi
}

RATS='teamviewer|anydesk|rustdesk|screenconnect|connectwise|splashtop|logmein|gotomypc|vncserver|osxvnc|vine server|tightvnc|realvnc|x11vnc|ngrok|tailscale|zerotier|chisel|frpc|frps|cloudflared|meshagent|meshcentral|tmate|nomachine|nxserver|parsec|dwagent|dwservice|remotepc|zohoassist|chrome_remote_desktop|ammyy|supremo|sshuttle|ligolo|sliver|poseidon|apfell|merlin|meterpreter|mythic|pwncat|revshell'
chk_rat() {
    sec rat "Remote-access tools: a way back in that survives password changes"
    cr_f=0
    cr_h=$(ps -axo pid=,user=,comm= 2>/dev/null | grep -v -E ' /(System|usr/libexec|usr/sbin|usr/bin|sbin|bin)/' | awk '{n = $0; sub(/.*\//, "", n); print n "|" $0}' | grep -E -i "^[^|]*($RATS)" | cut -d'|' -f2- | first 8)
    [ -n "$cr_h" ] && { say "  !! running:"; printf '%s\n' "$cr_h" | cut -c1-160 | ind | sed 's/^/  /'; cr_f=1; }
    cr_h=$( { ls -d /Applications/* /Applications/Utilities/* /usr/local/bin/* /opt/homebrew/bin/* /usr/local/mesh_services 2>/dev/null; launch_files; } | awk '{n = $0; sub(/.*\//, "", n); print n "|" $0}' | grep -E -i "^[^|]*($RATS)" | cut -d'|' -f2- | first 10)
    [ -n "$cr_h" ] && { say "  !! installed:"; printf '%s\n' "$cr_h" | ind | sed 's/^/  /'; cr_f=1; }
    ard_on && say "  Remote Management (Apple Remote Desktop) is running. It is Apple's own, but it is full remote control: off unless your team uses it (menu 14)."
    if [ -f /Library/Preferences/com.apple.VNCSettings.txt ]; then
        say "  !! a VNC password is set (/Library/Preferences/com.apple.VNCSettings.txt). It is only scrambled, not encrypted: anyone who reads the file has it."; cr_f=1
    fi
    if [ "$cr_f" = 1 ]; then flag; nxt "ask your lead if the team installed it. If not: save it (choice 5), stop its launchd job, move the app into the vault."
    else ok "no known remote-access or tunnel tool running or installed"; fi
}

chk_procs() {
    sec procs "Running programs: odd places, no signature, shells talking to the network"
    cq=$(T cq); exe_table > "$cq.all" 2>/dev/null
    cq_f=0
    lsof -nP +c 0 -iTCP 2>/dev/null | awk 'NR > 1 {print $2}' | sort -u > "$cq.net"
    # shells and script interpreters that hold a network connection
    lsof -nP +c 0 -iTCP 2>/dev/null | awk 'NR > 1 && $1 ~ /^(bash|sh|zsh|ksh|dash|tcsh|csh|python[0-9.]*|Python|perl[0-9.]*|ruby|php|osascript|nc|ncat|netcat|socat|telnet|expect|awk|lua)$/ {print $1 " (pid " $2 ", " $3 ")  " $9 " " $10}' | sort -u > "$cq.sh"
    if [ -s "$cq.sh" ]; then
        say "  !! a shell or script interpreter holds a network connection (this is what a reverse shell looks like):"
        head -8 "$cq.sh" | ind | sed 's/^/  /'; cq_f=1
    fi
    cut -d'|' -f3 "$cq.all" | sort -u | grep -v -E '^/(System|usr/(bin|sbin|libexec|lib|share)|sbin|bin|Library/Apple|private/var/db/com\.apple\.xpc\.roleaccountd\.staging|Library/Developer/CommandLineTools|Applications/Xcode[^/]*\.app)/' > "$cq.paths"
    : > "$cq.rep"
    while read -r cq_p; do
        [ -n "$cq_p" ] || continue
        cq_w=''
        odd_path "$cq_p" && cq_w="runs from a temporary, shared or hidden folder"
        [ -e "$cq_p" ] || cq_w="${cq_w:+$cq_w; }its file is gone from disk"
        cq_s=$(sig_of "$cq_p")
        cq_i=$(awk -F'|' -v p="$cq_p" '$3 == p {print $1}' "$cq.all" | first 1)
        cq_u=$(awk -F'|' -v p="$cq_p" '$3 == p {print $2}' "$cq.all" | first 1)
        if sig_bad "$cq_s" && grep -q -x "$cq_i" "$cq.net"; then cq_w="${cq_w:+$cq_w; }not signed ($cq_s) and it talks on the network"; fi
        case "$cq_s" in broken*) cq_w="${cq_w:+$cq_w; }$cq_s" ;; esac
        if [ -n "$cq_w" ]; then say "  !! pid $cq_i ($cq_u) $cq_p"; say "       $cq_w"
        elif sig_bad "$cq_s"; then say "     not signed ($cq_s): pid $cq_i ($cq_u) $cq_p" >> "$cq.rep"; fi
    done < "$cq.paths" > "$cq.bad"
    if [ -s "$cq.bad" ]; then sanitize < "$cq.bad" | first 40; cq_f=1; fi
    if [ -s "$cq.rep" ]; then say "  Not signed by Apple or a known developer, no network use seen (review; Homebrew tools look like this):"; head -12 "$cq.rep" | sanitize; fi
    # names made to look like something else
    ps -axo pid=,user=,comm= 2>/dev/null | awk '{c = $3; for (i = 4; i <= NF; i++) c = c " " $i; n = c; sub(/.*\//, "", n); if (n ~ /^\./ || n ~ /^ / || n ~ /[[:space:]]$/) print "  !! odd process name: pid " $1 " (" $2 ") " c}' | sanitize | first 5 > "$cq.nm"
    [ -s "$cq.nm" ] && { cat "$cq.nm"; cq_f=1; }
    rm -f "$cq.all" "$cq.net" "$cq.sh" "$cq.paths" "$cq.rep" "$cq.bad" "$cq.nm"
    if [ "$cq_f" = 1 ]; then flag; nxt "look at one: ps -p <pid> -o pid,ppid,user,lstart,command ; lsof -p <pid>. Save it (choice 5) BEFORE you kill it: kill -9 <pid>"
    else ok "no program runs from a temporary or hidden folder, and no shell holds a network connection"; fi
}

chk_listen() {
    sec listen "Listening ports: what can be reached from the network"
    cn=$(T cn); listen_table > "$cn"; cn_f=0
    while IFS='|' read -r cn_p cn_a cn_c cn_u cn_i; do
        cn_n=${cn_a##*:}; cn_h=$(port_hint "$cn_n")
        cn_l=''; case "$cn_a" in 127.0.0.1:*|'[::1]:'*) cn_l=' (this box only)' ;; esac
        cn_x=''
        cn_k=$cn_a; case "$cn_n" in *[!0-9]*|'') ;; *) [ "$cn_n" -ge 49152 ] && cn_k="${cn_a%:*}:(high port)" ;; esac
        if [ -f "$BASE" ] && [ -z "$cn_l" ] && ! grep -q -x -F "LISTEN=$cn_p $cn_k $cn_c" "$BASE"; then cn_x='  <- NEW since the baseline'; [ -z "$cn_l" ] && cn_f=1; fi
        attack_port "$cn_n" && { cn_x="$cn_x  <- a port attack tools use by default"; cn_f=1; }
        if [ "$cn_c" != launchd ] && [ -z "$cn_l" ]; then
            cn_e=$(exe_of "$cn_i")
            if [ -n "$cn_e" ]; then
                odd_path "$cn_e" && { cn_x="$cn_x  <- program runs from $cn_e"; cn_f=1; }
                case "$cn_e" in /System/*|/usr/libexec/*|/usr/sbin/*|/usr/bin/*|/sbin/*) ;; *) cn_s=$(sig_of "$cn_e"); sig_bad "$cn_s" && cn_x="$cn_x  [not signed: $cn_s]" ;; esac
            fi
        fi
        [ "$cn_c" = launchd ] && cn_c="launchd (starts the service when someone connects)"
        say "  $cn_p $cn_a  $cn_c  ($cn_u)${cn_h:+  = $cn_h}$cn_l$cn_x" | sanitize
    done < "$cn"
    [ -s "$cn" ] || say "  nothing is listening"
    rm -f "$cn"
    if [ "$cn_f" = 1 ]; then flag; nxt "a NEW or odd listener is either a service your team started or a backdoor. Find its program: lsof -nP -iTCP:<port> ; turn a sharing service off: menu 14"; fi
    return 0
}

chk_sharing() {
    sec sharing "Sharing services: what this Mac offers to the network"
    ch_f=0
    printf '%s\n' "$SHARE_LIST" | while IFS='|' read -r ch_k ch_l ch_p ch_n; do
        [ -f "$ch_p" ] || continue
        [ "$(share_state "$ch_l")" = on ] || continue
        case "$ch_k" in
            telnet|ftp|tftp|uucp|rae|afp) say "  !! ON: $ch_n   (old or risky; off unless it is scored)" ;;
            *) say "  ON: $ch_n" ;;
        esac
    done > "$(T ch)"
    cat "$(T ch)"; grep -q '!!' "$(T ch)" && ch_f=1
    [ -s "$(T ch)" ] || say "  none of the built-in sharing services is on"
    rm -f "$(T ch)"
    ard_on && say "  ON: Remote Management (Apple Remote Desktop), port 3283 and 5900"
    if [ "$(defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess 2>/dev/null)" = 1 ]; then say "  !! SMB guest access is allowed: shared folders open with no password"; ch_f=1; fi
    sharing -l 2>/dev/null | awk '/^name:/ {n = $0; sub(/^name:[[:space:]]*/, "", n)} /^path:/ {p = $0; sub(/^path:[[:space:]]*/, "", p)} /guest access:[[:space:]]*1/ {print "  shared folder \"" n "\" (" p ") allows guests"}' | sort -u | sanitize
    [ -s /etc/exports ] && { say "  !! NFS exports (/etc/exports):"; grep -v -E '^[[:space:]]*(#|$)' /etc/exports | ind | sed 's/^/  /'; ch_f=1; }
    ch_c=$(cupsctl 2>/dev/null | grep -E '^_(remote_admin|remote_any|share_printers)=1' | tr '\n' ' ')
    [ -n "$ch_c" ] && { say "  !! printing is open to the network: $ch_c"; ch_f=1; }
    [ "$(defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null | grep -c 'Enabled = 1')" -gt 0 ] 2>/dev/null && { say "  !! Internet Sharing is on: this Mac is acting as a router"; ch_f=1; }
    if have serveradmin; then say "  macOS Server is installed. Its services:"; tmo 20 serveradmin list 2>/dev/null | while read -r ch_s; do ch_t=$(tmo 10 serveradmin status "$ch_s" 2>/dev/null | grep -c 'RUNNING'); [ "$ch_t" -gt 0 ] && say "    running: $ch_s"; done; fi
    if [ "$ch_f" = 1 ]; then flag; nxt "turn off what is not scored: menu choice 14 (each one asks first, and can be turned back on)"
    else say "  Leave on what is scored. Everything else: off (menu choice 14)."; fi
}

chk_net() {
    sec net "Network settings: DNS, proxies, /etc/hosts, sniffing, firewall"
    ce_f=0
    say "  DNS servers: $(dns_servers)"
    for ce_r in /etc/resolver/*; do [ -f "$ce_r" ] && { say "  !! extra resolver file $ce_r sends some names to: $(awk '/nameserver/ {print $2}' "$ce_r" | tr '\n' ' ')" | sanitize; ce_f=1; }; done
    ce_p=$(proxy_on)
    [ -n "$ce_p" ] && { say "  !! a proxy is set: $ce_p" | sanitize; say "       every web request of this Mac goes through it"; ce_f=1; }
    ce_h=$(hosts_lines)
    if [ -n "$ce_h" ]; then
        say "  Extra lines in /etc/hosts:"; printf '%s\n' "$ce_h" | ind | sed 's/^/  /'
        printf '%s\n' "$ce_h" | grep -E -i 'apple\.com|icloud|github|microsoft|google|update|swscan|ocsp|mesu' >/dev/null && { say "  !! a line above points an update, sign-in or code site somewhere else"; ce_f=1; }
    fi
    ce_i=$(ifconfig 2>/dev/null | awk '/^[a-z0-9]+: / {i = $1} /PROMISC/ {print i}' | tr -d ':' | tr '\n' ' ')
    [ -n "$ce_i" ] && { say "  !! interface in promiscuous mode (something is capturing traffic): $ce_i   find it: lsof -n | grep -i bpf"; ce_f=1; }
    if alf_on; then say "  Application firewall: on ($("$ALF" --getstealthmode 2>/dev/null | first 1))"; else say "  Application firewall: off"; fi
    if pf_on; then say "  Packet filter (pf): on"; else say "  Packet filter (pf): off"; fi
    ce_b=$(blocked_list | wc -l | tr -d ' ')
    if [ "${ce_b:-0}" -gt 0 ]; then
        if pf_on && pfctl -a mac30 -s rules 2>/dev/null | grep -q block; then say "  Your $ce_b block(s) are in force."
        else say "  !! you have $ce_b saved block(s), but they are NOT in force (a reboot or someone turned pf off). Put them back: sh mac30.sh block"; ce_f=1; fi
    fi
    if lock_on; then
        if pf_on && pfctl -a mac30 -s rules 2>/dev/null | grep -q 'block drop in quick all'; then say "  Lockdown is in force.   In: tcp $(lock_get TCP)  udp $(lock_get UDP)  ping $(lock_get PING)   Out: $(lock_get OUT)"
        else say "  !! the lockdown is saved, but it is NOT in force (a reboot or someone turned pf off). Put it back: sh mac30.sh block"; ce_f=1; fi
    else say "  Lockdown (only scored ports in): off   (menu 29)"; fi
    if [ "$ce_f" = 1 ]; then flag; nxt "DNS and proxy: System Settings > Network > (your connection) > Details, or networksetup -setdnsservers / -setwebproxystate <service> off"
    fi
    return 0
}

WEBROOTS='/Library/WebServer/Documents /Library/WebServer/CGI-Executables /Library/Server/Web/Data/Sites /usr/local/var/www /opt/homebrew/var/www /usr/local/www /Library/Tomcat/webapps'
chk_web() {
    sec web "Web server: is one running, and is there a web shell in it"
    cw_f=0
    cw_r=$(ps -axo comm= 2>/dev/null | grep -E -i 'httpd|nginx|apache|tomcat|php-fpm|caddy|lighttpd|node$' | sort | uniq -c | awk '{print $2 " x" $1}' | tr '\n' ' ')
    if [ -n "$cw_r" ]; then say "  Running: $cw_r"; else say "  No web server is running."; fi
    cw_l=$(T cw)
    { for cw_d in $WEBROOTS; do [ -d "$cw_d" ] && say "$cw_d"; done; homes | while IFS='|' read -r cw_u cw_h; do [ -d "$cw_h/Sites" ] && say "$cw_h/Sites"; done; } > "$cw_l"
    while read -r cw_d; do
        tmo 30 find "$cw_d" -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.jsp*' -o -name '*.cgi' -o -name '*.pl' -o -name '*.py' -o -name '*.sh' -o -name '*.asp*' \) -size -2000k 2>/dev/null | first 400 | while read -r cw_p; do
            if grep -l -E -i 'eval *\(|base64_decode *\(|shell_exec *\(|passthru *\(|system *\(|popen *\(|proc_open *\(|assert *\(|Runtime\.getRuntime|ProcessBuilder|os\.system|subprocess|/bin/(ba)?sh|cmd=|\$_(GET|POST|REQUEST|COOKIE) *\[' "$cw_p" >/dev/null 2>&1; then
                say "  !! $cw_p   (changed $(mins_ago "$cw_p") minutes ago, $(fowner "$cw_p"))"
            fi
        done
    done < "$cw_l" | sanitize | first 20 > "$cw_l.hit"
    if [ -s "$cw_l.hit" ]; then cat "$cw_l.hit"; cw_f=1; fi
    rm -f "$cw_l" "$cw_l.hit"
    if [ "$cw_f" = 1 ]; then flag; nxt "a web shell runs any command typed into a web page. Read the file. If it is not part of the site: save it (choice 5), then move it out of the web folder."
    else ok "no script in the web folders runs commands from a web request"; fi
}

chk_temp() {
    sec temp "Temporary and shared folders: where droppers land"
    ct=$(T ct)
    for ct_d in /private/tmp /private/var/tmp /Users/Shared /Library/Caches; do
        [ -d "$ct_d" ] || continue
        tmo 20 find "$ct_d" -maxdepth 3 -type f \( -perm -100 -o -name '.*' -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.command' -o -name '*.dylib' -o -name '*.plist' -o -name '*.scpt' -o -name '*.jxa' \) 2>/dev/null
    done | grep -v -E '/\.DS_Store$|/com\.apple\.|/\.keystone|\.X[0-9]+-lock$|/\.localized$|/\.mac30|/powerlog/|/\.font|/\.s\.PGSQL|/Users/Shared/\.betamigrated$|/\.com\.apple\.|/\.CFUserTextEncoding$' | grep -v -F "$VAULT" | first 40 > "$ct"
    if [ -s "$ct" ]; then
        say "  Programs, scripts and hidden files there (newest change first):"
        while read -r ct_p; do say "$(mtime "$ct_p") $ct_p"; done < "$ct" | sort -rn | first 20 | while read -r ct_m ct_p; do
            say "  !! $ct_p   ($(fowner "$ct_p"), changed $(( ($(date +%s) - ct_m) / 60 )) min ago)"
        done | sanitize
        flag; nxt "what is it? file <path> ; codesign -dv <path> ; strings <path> | head. Save it (choice 5) before you remove it."
    else ok "no program, script or hidden file in /tmp, /var/tmp, /Users/Shared or /Library/Caches"; fi
    rm -f "$ct"
}

chk_tamper() {
    sec tamper "Tampering: locked files, cleared logs, time tricks"
    cm_f=0
    cm_l=$(tmo 30 find /etc /Library/LaunchDaemons /Library/LaunchAgents /Library/Preferences /usr/local/bin /var/root/.ssh /Users/*/.ssh /Users/*/Library/LaunchAgents -maxdepth 2 \( -flags +uchg -o -flags +schg -o -flags +uappnd -o -flags +sappnd \) 2>/dev/null | first 15)
    [ -n "$cm_l" ] && { say "  !! locked files (even root cannot change them until the lock is removed):"; printf '%s\n' "$cm_l" | ind | sed 's/^/  /'; say "       unlock: chflags nouchg,noschg <file>   (schg needs SIP off or single-user mode)"; cm_f=1; }
    cm_s="$VAULT/.logsizes_$HOST"
    : > "$cm_s.new"
    for cm_p in /var/log/system.log /var/log/install.log /var/log/apache2/access_log /var/log/wifi.log; do
        [ -f "$cm_p" ] || continue
        cm_z=$(fsize "$cm_p"); say "$cm_p $cm_z" >> "$cm_s.new"
        cm_o=$(awk -v p="$cm_p" '$1 == p {print $2}' "$cm_s" 2>/dev/null)
        if [ -n "$cm_o" ] && [ "$cm_z" -lt "$cm_o" ]; then
            if ls "$cm_p".0* >/dev/null 2>&1 && [ "$(mins_ago "$(ls -t "$cm_p".0* | first 1)")" -lt 60 ]; then :
            else say "  !! $cm_p got SMALLER since the last hunt ($cm_o -> $cm_z bytes): it was cut or cleared"; cm_f=1; fi
        fi
    done
    cp "$cm_s" "$cm_s.old" 2>/dev/null
    mv "$cm_s.new" "$cm_s" 2>/dev/null
    # the system log database is a set of files; "log erase" removes nearly all of them at once
    if [ -d /var/db/diagnostics/Persist ]; then
        cm_n=$(ls /var/db/diagnostics/Persist 2>/dev/null | grep -c tracev3)
        say "/var/db/diagnostics/Persist $cm_n" >> "$cm_s"
        cm_o=$(awk '$1 == "/var/db/diagnostics/Persist" {print $2}' "$cm_s.old" 2>/dev/null)
        if [ -n "$cm_o" ] && [ "$cm_o" -ge 4 ] && [ "$cm_n" -lt $((cm_o / 2)) ]; then say "  !! the system log database lost most of its files since the last hunt ($cm_o -> $cm_n): someone ran \"log erase\""; cm_f=1; fi
    fi
    rm -f "$cm_s.old"
    if [ "$cm_f" = 1 ]; then flag; nxt "write down the time and tell your lead: cleared logs go in the incident report."
    else ok "no locked file in the key folders, no log got smaller"; fi
}

chk_power() {
    sec power "Special access: programs allowed to read every file, or control the screen and keyboard"
    if ! fda_ok; then fda_note; return 0; fi
    cv=$(T cv); tcc_power > "$cv"; cv_f=0
    if [ -s "$cv" ]; then
        while IFS='|' read -r cv_k cv_c cv_w; do
            cv_x=''
            case "$cv_c" in /*) odd_path "$cv_c" && cv_x='  <- runs from a temporary, shared or hidden folder'; [ -e "$cv_c" ] || cv_x="$cv_x  <- program is gone" ;; esac
            case "$cv_c" in /bin/sh|/bin/bash|/bin/zsh|/usr/bin/osascript|/usr/bin/python*|/usr/bin/perl|/usr/bin/ruby|/usr/sbin/cron) case "$cv_k" in SystemPolicyAllFiles|Accessibility|ScreenCapture|ListenEvent|PostEvent) cv_x="$cv_x  <- a shell or script tool with this access gives it to every script" ;; esac ;; esac
            [ -n "$cv_x" ] && cv_f=1
            say "  $cv_k: $cv_c ($cv_w)$cv_x"
        done < "$cv" | sanitize
        grep -q -E '^(SystemPolicyAllFiles|Accessibility|ScreenCapture|ListenEvent|PostEvent)\|(/bin/(ba|z)?sh|/usr/bin/osascript|/usr/bin/python|/usr/bin/perl|/usr/bin/ruby)' "$cv" && cv_f=1
        while IFS='|' read -r cv_k cv_c cv_w; do case "$cv_c" in /*) if odd_path "$cv_c" || [ ! -e "$cv_c" ]; then cv_f=1; fi ;; esac; done < "$cv"
        say "  AllFiles = Full Disk Access, ListenEvent/PostEvent = read/type keys, ScreenCapture = see the screen."
    else ok "no program has been given full disk, screen or keyboard access"; fi
    rm -f "$cv"
    if [ "$cv_f" = 1 ]; then flag; nxt "remove one: System Settings > Privacy & Security, or: tccutil reset All <bundle id>"; fi
    return 0
}

# One look at who this box is talking to right now. The c2 mode watches for 30 seconds.
chk_talk() {
    sec talk "Talking out: programs connected to other machines right now"
    cb=$(T cb); conns > "$cb"; cb_f=0
    if [ ! -s "$cb" ]; then ok "no program has a connection open to another machine"; rm -f "$cb"; return 0; fi
    while IFS='|' read -r cb_c cb_i cb_u cb_r cb_p cb_l; do
        case "$cb_r" in 127.*|::1|'') continue ;; esac
        case "$cb_l" in 22|5900|445|80|443|3283|548) cb_d='in ' ;; *) cb_d='out' ;; esac
        cb_x=''
        outside "$cb_r" && cb_x='  <- outside your networks'
        case "$cb_c" in bash|sh|zsh|ksh|python*|Python|perl*|ruby|osascript|nc|ncat|socat|php) cb_x="$cb_x  <- a shell or script tool"; cb_f=1 ;; esac
        case "$cb_p" in 4444|1337|31337|9001|6666|6667|8888|50050|40056|7443) cb_x="$cb_x  <- a port attack tools use by default"; cb_f=1 ;; esac
        say "  $cb_d $cb_c (pid $cb_i, $cb_u) <-> $cb_r:$cb_p$cb_x"
    done < "$cb" | sort -u | sanitize | first 40
    grep -q -E '^(bash|sh|zsh|ksh|python[^|]*|Python|perl[^|]*|ruby|osascript|nc|ncat|socat|php)\|' "$cb" && cb_f=1
    awk -F'|' '$5 ~ /^(4444|1337|31337|9001|6666|6667|8888|50050|40056|7443)$/ {f = 1} END {exit !f}' "$cb" && cb_f=1
    rm -f "$cb"
    if [ "$cb_f" = 1 ]; then flag; nxt "watch it for 30 seconds: menu choice 3 (Find C2). Then trace the address (4) and block it (8)."; fi
    return 0
}

chk_extra() {
    sec extra "More hiding places: root-for-anyone files, look-alike commands, root helpers, traffic redirects"
    xe_f=0
    xe=$(T xe); suid_quick > "$xe"
    if [ -s "$xe" ]; then
        while read -r xe_p; do
            xe_s=$(sig_of "$xe_p"); xe_o=$(fown "$xe_p"); xe_x=''
            odd_path "$xe_p" && xe_x='  <- in a temporary, shared or hidden folder'
            case "$xe_p" in /Users/*|/private/var/root/*) xe_x="$xe_x  <- in a home folder" ;; esac
            if [ -f "$BASE" ] && ! grep -q -F "SETUID=$xe_p " "$BASE"; then xe_x="$xe_x  <- NEW since the baseline"; fi
            case "$xe_o" in
                0\ *) case "$xe_s" in dev:*) xe_d=1 ;; *) xe_d=0 ;; esac
                    if [ "$xe_d" = 0 ] || [ -n "$xe_x" ]; then say "  !! runs as root for anyone: $xe_p  ($(fowner "$xe_p"), signed: $xe_s)$xe_x"; else say "     runs as root for anyone: $xe_p  ($(fowner "$xe_p"), signed: $xe_s)"; fi ;;
                *) [ -n "$xe_x" ] && say "     set-user-ID or set-group-ID: $xe_p  ($(fowner "$xe_p"))$xe_x" ;;
            esac
        done < "$xe" > "$xe.out"
        sanitize < "$xe.out" | first 25
        grep -q '!!' "$xe.out" && xe_f=1
        rm -f "$xe.out"
    fi
    rm -f "$xe"
    xe_l=$(shadow_cmds)
    if [ -n "$xe_l" ]; then
        say "  !! commands with a system name, in a folder that is searched BEFORE the system folders:"
        printf '%s\n' "$xe_l" | while read -r xe_p; do say "       $xe_p  ($(fowner "$xe_p"), signed: $(sig_of "$xe_p"))"; done | sanitize
        say "       typing the name runs this file, not Apple's. Use the full path to be safe: /usr/bin/sudo, /bin/ls, /bin/ps"
        xe_f=1
    fi
    for xe_d in "launchctl getenv DYLD_INSERT_LIBRARIES" "launchctl getenv DYLD_LIBRARY_PATH" "launchctl getenv DYLD_FRAMEWORK_PATH"; do
        xe_v=$($xe_d 2>/dev/null)
        [ -n "$xe_v" ] && { say "  !! launchd hands every new program this setting: ${xe_d##* } = $xe_v   (remove: launchctl unsetenv ${xe_d##* })" | sanitize; xe_f=1; }
    done
    xe_n=0
    for xe_p in /Library/PrivilegedHelperTools/*; do
        [ -f "$xe_p" ] || continue
        xe_n=$((xe_n + 1)); xe_s=$(sig_of "$xe_p")
        if sig_bad "$xe_s"; then say "  !! root helper that is not signed by a developer: $xe_p ($xe_s)" | sanitize; xe_f=1
        elif [ -f "$BASE" ] && ! grep -q -F "HELPER=$xe_p " "$BASE"; then say "  !! root helper that was not there at the baseline: $xe_p ($xe_s)" | sanitize; xe_f=1; fi
    done
    [ "$xe_n" -gt 0 ] && say "  Root helpers installed by apps: $xe_n   (ls -la /Library/PrivilegedHelperTools)"
    xe_r=$(pf_redirects)
    if [ -n "$xe_r" ]; then
        say "  !! the packet filter sends traffic somewhere else (rdr = redirect, nat = rewrite the sender):"
        printf '%s\n' "$xe_r" | first 8 | ind | sed 's/^/  /'
        say "       see them: pfctl -sn   and for a name in [ ]: pfctl -a <name> -sn      remove them: pfctl -a <name> -F nat"
        xe_f=1
    fi
    [ "$(sysctl -n net.inet.ip.forwarding 2>/dev/null)" = 1 ] && { say "  !! packet forwarding is ON: this Mac passes traffic on for other machines (turn off: sysctl -w net.inet.ip.forwarding=0). Normal only with Internet Sharing."; xe_f=1; }
    xe_a=$(user_autoruns | grep -v -E '\|.*/\.(vimrc|gitconfig)$')
    if [ -n "$xe_a" ]; then
        printf '%s\n' "$xe_a" | while IFS='|' read -r xe_u xe_p; do
            if [ -f "$xe_p" ]; then xe_k="AUTORUN=$xe_u: $xe_p $(short "$xe_p")"; else xe_k="AUTORUN=$xe_u: $xe_p"; fi
            case "$xe_p" in
                'Terminal runs a command'*) say "  !! $xe_u: $xe_p  <- check this command" ;;
                *) if [ -f "$BASE" ]; then
                       grep -q -x -F "$xe_k" "$BASE" && continue
                       if grep -q -F "AUTORUN=$xe_u: $xe_p " "$BASE"; then say "  !! $xe_u: $xe_p  <- CHANGED since the baseline"; else say "  !! $xe_u: $xe_p  <- NEW since the baseline"; fi
                   else
                       # no baseline yet: Apple's sample Folder Action scripts are not worth a line
                       case "$xe_p" in "/Library/Scripts/Folder Action Scripts/"*) continue ;; esac
                       say "     $xe_u: $xe_p"
                   fi ;;
            esac
        done | sanitize | first 15 > "$(T xe2)"
        if [ -s "$(T xe2)" ]; then say "  Startup scripts and commands of people (terminal apps, Folder Actions, script tools):"; cat "$(T xe2)"; fi
        grep -q '!!' "$(T xe2)" && xe_f=1; rm -f "$(T xe2)"
    fi
    homes | while IFS='|' read -r xe_u xe_h; do
        for xe_p in "$xe_h/.vimrc" "$xe_h/.gitconfig" "$xe_h/.ssh/config"; do
            [ -f "$xe_p" ] || continue
            xe_g=$(grep -n -E -i '^[[:space:]]*(ProxyCommand|LocalCommand|PermitLocalCommand +yes)|autocmd.*(system|!)|^[[:space:]]*(sshCommand|editor|pager|fsmonitor|hooksPath)[[:space:]]*=.*(/tmp/|curl |nc |bash -|sh -c)|\[alias\]' "$xe_p" 2>/dev/null | grep -v '\[alias\]' | first 3)
            [ -n "$xe_g" ] && { say "  !! $xe_p runs a command by itself:"; printf '%s\n' "$xe_g" | cut -c1-150 | sed 's/^/       line /' | sanitize; }
        done
    done > "$(T xe3)"
    [ -s "$(T xe3)" ] && { cat "$(T xe3)"; xe_f=1; }
    rm -f "$(T xe3)"
    hidden_flagged | while read -r xe_p; do
        if [ -f "$BASE" ]; then grep -q -x -F "HIDDEN=$xe_p" "$BASE" && continue; say "    $xe_p  <- NEW since the baseline"; else say "    $xe_p"; fi
    done | sanitize > "$(T xe4)"
    if [ -s "$(T xe4)" ]; then say "  !! marked hidden with a file flag (Finder does not show them; ls does):"; cat "$(T xe4)"; say "       show: chflags nohidden <path>"; xe_f=1; fi
    rm -f "$(T xe4)"
    xe_n=$(dscl . -list /Users naprivs 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
    [ -n "$xe_n" ] && say "  Accounts with their own Remote Management rights: $xe_n  (remove: dscl . -delete /Users/<name> naprivs)"
    if [ "$xe_f" = 1 ]; then flag; nxt "a set-user-ID copy of a shell is a root backdoor: save it (choice 5), then: chmod u-s,g-s <file>. A look-alike command: move it into the vault."
    else ok "no root-for-anyone file outside the system, no look-alike command, no redirect, no unsigned root helper"; fi
}

every_check() {
    chk_self; chk_accounts; chk_admins; chk_sudo; chk_keys; chk_sshd; chk_logins "${1:-60}"; chk_launchd; chk_items; chk_shellinit; chk_auth
    chk_system; chk_rat; chk_procs; chk_listen; chk_sharing; chk_net; chk_web; chk_temp; chk_extra; chk_tamper; chk_power; chk_talk
}
summary() {
    say ""
    say "======================================================================"
    if [ "$NFOUND" = 0 ]; then say "SUMMARY: nothing flagged. Keep hunting every 30 minutes."
    else
        say "SUMMARY: $NFOUND check(s) need a look (the lines marked !!):"
        printf '%s\n' "$FOUND" | tr '|' '\n' | grep . | sed 's/^/  - /'
        say "Not every !! is red team. Check each against what your team installed, then write a note (menu 6)."
    fi
    fda_ok || say "Terminal has no Full Disk Access, so some checks saw less (see the top of this script)."
}

# ---------------------------------------------------------------- macOS: inventory, baseline, backup, hunt
mac_where() {
    say "== Where am I"
    say "  Name:     $HOST   (computer name: $(scutil --get ComputerName 2>/dev/null))"
    say "  System:   $(mac_name)   model: $(sysctl -n hw.model 2>/dev/null)"
    say "  Up since: $(uptime 2>/dev/null | sed 's/^ *//')"
    say "  Time:     $(date)   ($(now_utc))"
    say "  Addresses:"
    ifconfig 2>/dev/null | awk '/^[a-z0-9]+: / {i = $1} /inet / && $2 != "127.0.0.1" {print "    " i " " $2 " netmask " $4}'
    say "  Gateway:  $(route -n get default 2>/dev/null | awk '/gateway:/ {print $2}')   DNS: $(dns_servers)"
    mw_d=$(dsconfigad -show 2>/dev/null | awk -F'= ' '/Active Directory Domain/ {print $2}')
    [ -n "$mw_d" ] && say "  Domain:   joined to Active Directory domain $mw_d"
    say "  Logged in: $(who 2>/dev/null | awk '{print $1 " (" $2 ")"}' | sort -u | tr '\n' ' ')"
    [ -n "$OURNETS" ] && say "  Your networks: $OURNETS"
    return 0
}
do_where() { need_root; mac_version; if [ "$OS" = mac ]; then mac_where; else cros_where; fi; }

recon_body() {
    say "== Inventory of $HOST: $(mac_name)   $(date)"
    fda_ok || fda_note
    mac_where
    every_check 1440
    sec bugs "Old versions and loose settings (the full list: menu choice 15)"
    mac_bugs_short
    summary
}
do_recon() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_recon; return; fi
    recon_body
    if [ ! -f "$BASE" ]; then
        take_snapshot "$BASE"
        cp "$BASE" "$VAULT/snap_${HOST}_$TS.txt"
        say ""
        say "Baseline saved: $BASE"
        say "Its seal: $(seal "$BASE")   <- write this on paper. The menu shows it; if it changes, the baseline was edited."
    else
        say ""
        say "A baseline already exists (made $(hm_of "$(mtime "$BASE")"), seal $(seal "$BASE")). It was NOT replaced: the hunt compares against it."
        say "To start over on purpose: move $BASE away, then run this again."
    fi
    touch "$VAULT/.stamp_$HOST"
}

# What to copy at the start of the game. Missing ones are skipped.
MAC_BACKUP='/private/etc /Library/LaunchDaemons /Library/LaunchAgents /Library/Preferences /Library/Security /Library/StartupItems /Library/WebServer /Library/Server/Web /usr/local/etc /opt/homebrew/etc /private/var/at /private/var/db/dslocal/nodes/Default /private/var/root/.ssh /private/var/root/Library/LaunchAgents'
do_backup() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_backup; return; fi
    db_out="$VAULT/backup_${HOST}_$TS.tar.gz"
    db_l=$(T db); : > "$db_l"
    say "== Backup of $HOST into the vault"
    for db_p in $MAC_BACKUP; do
        [ -e "$db_p" ] || continue
        db_k=$(du -sk "$db_p" 2>/dev/null | awk '{print $1}')
        if [ "${db_k:-0}" -gt $((MAXMB * 1024)) ]; then say "  skipped $db_p: $((db_k / 1024)) MB is over the ${MAXMB} MB limit (raise it: MAXMB=2000 sudo sh mac30.sh backup)"; continue; fi
        say "$db_p" >> "$db_l"; say "  + $db_p ($((db_k / 1024)) MB)"
    done
    homes | while IFS='|' read -r db_u db_h; do
        for db_p in .ssh .zshrc .zshenv .zprofile .zlogin .bash_profile .bashrc .profile Library/LaunchAgents Sites; do
            [ -e "$db_h/$db_p" ] && say "$db_h/$db_p"
        done
    done >> "$db_l"
    say "  + shell files, .ssh and LaunchAgents of every home folder"
    # the file list is given on standard input, so names with spaces are safe
    tar -czf "$db_out" -T "$db_l" 2>"$VAULT/.backup_errors.txt"
    chmod 600 "$db_out"
    rm -f "$db_l"
    if [ -s "$db_out" ]; then
        say "Saved: $db_out ($(du -h "$db_out" | awk '{print $1}')), fingerprint $(short "$db_out")"
        say "Restore one file later: menu choice 17, or: sudo sh mac30.sh restore <path>"
        [ -s "$VAULT/.backup_errors.txt" ] && say "Some files could not be read ($(wc -l < "$VAULT/.backup_errors.txt" | tr -d ' ') lines in $VAULT/.backup_errors.txt). $(fda_ok || say 'Give Terminal Full Disk Access for a full backup.')"
        autonote "backup made: $db_out"
    else
        say "The backup failed. See $VAULT/.backup_errors.txt"
    fi
    crontab -l > "$VAULT/crontab_root_$TS.txt" 2>/dev/null
    pfctl -sr > "$VAULT/pf_rules_$TS.txt" 2>/dev/null
    cp /etc/pf.conf "$VAULT/pf.conf.start" 2>/dev/null
    return 0
}

changed_files() {   # files changed in the last N minutes in the places that matter
    cf_m=$1
    tmo 60 find /private/etc /Library/LaunchDaemons /Library/LaunchAgents /Library/Preferences /Library/Security /Library/StartupItems /Library/WebServer /usr/local/bin /usr/local/etc /opt/homebrew/etc /private/var/at /Applications -maxdepth 4 -type f -cmin "-$cf_m" 2>/dev/null | grep -v -E '/cups/certs/|\.DS_Store$|/ntp\.drift|/at/jobs/\.(SEQ|lockfile)$|/ca-certificates/|\.plist\.lockfile$' | grep -v -F "$VAULT" | awk '{
        if ($0 ~ /^\/Library\/Preferences\//) {
            # Apple rewrites dozens of its own settings files all day: only the ones that matter for security are shown
            if ($0 ~ /\/(com\.apple\.(loginwindow|alf|security[^\/]*|RemoteManagement|RemoteDesktop|ARDAgent|VNCSettings|MCX|screensharing[^\/]*|smb\.server|SoftwareUpdate)\.(plist|txt)|SystemConfiguration\/(preferences|com\.apple\.smb\.server)\.plist)$/) print
            else if ($0 !~ /\/(com\.apple\.|SystemConfiguration\/|Audio\/|Logging\/|OpenDirectory\/|\.GlobalPreferences)/) print
        } else print }' | first 60
    homes | while IFS='|' read -r cf_u cf_h; do
        tmo 20 find "$cf_h/.ssh" "$cf_h/Library/LaunchAgents" "$cf_h/.zshrc" "$cf_h/.zshenv" "$cf_h/.zprofile" "$cf_h/.bash_profile" "$cf_h/.bashrc" "$cf_h/.profile" -maxdepth 2 -type f -cmin "-$cf_m" 2>/dev/null
    done | first 30
}
hunt_body() {
    say "== Hunt on $HOST   $(date)   ($(mac_name))"
    hb_new="$VAULT/snap_${HOST}_$TS.txt"
    take_snapshot "$hb_new"
    hb_last=$(ls -t "$VAULT"/snap_"${HOST}"_*.txt 2>/dev/null | grep -v -F "$hb_new" | first 1)
    hb_m=1440
    [ -f "$VAULT/.stamp_$HOST" ] && hb_m=$(( $(mins_ago "$VAULT/.stamp_$HOST") + 2 ))
    [ "$hb_m" -gt 1440 ] && hb_m=1440
    CUR="What changed"
    say ""
    say "== 1. What changed since the last hunt ($hb_m minutes ago)"
    [ -n "$LEARN" ] && learn last
    if [ -n "$hb_last" ]; then show_diff "$hb_last" "$hb_new" && { CUR="Changes since the last hunt"; flag; }
    else say "  (first hunt: nothing to compare with yet)"; fi
    say ""
    say "== 2. Files changed in the last $hb_m minutes"
    [ -n "$LEARN" ] && learn files
    hb_c=$(changed_files "$hb_m")
    if [ -n "$hb_c" ]; then printf '%s\n' "$hb_c" | while read -r hb_p; do say "  $hb_p   ($(fowner "$hb_p"))"; done | sanitize; else say "  none in the folders that matter"; fi
    if [ -s "$NOTES" ]; then say "  Your team's notes since then (changes you made yourselves):"; tail -n 6 "$NOTES" | ind | sed 's/^/  /'; fi
    if [ -f "$BASE" ]; then
        say ""
        say "== 3. Everything that changed since the start of the game (baseline seal $(seal "$BASE"))"
        [ -n "$LEARN" ] && learn base
        show_diff "$BASE" "$hb_new" | first 80
    else
        say ""
        say "== 3. No baseline yet. Make one now: menu choice 1 (sudo sh mac30.sh all)"
    fi
    every_check "$hb_m"
    summary
    touch "$VAULT/.stamp_$HOST"
    # keep the vault small: the 40 newest snapshots
    ls -t "$VAULT"/snap_"${HOST}"_*.txt 2>/dev/null | tail -n +41 | while read -r hb_o; do rm -f "$hb_o"; done
}
do_hunt() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_hunt; return; fi
    hunt_body
}

# ---------------------------------------------------------------- find C2
# An agent has to call home. Watch every connection for 30 seconds: a program that
# keeps one open to the same outside address, or keeps calling it, is the one to check.
do_c2() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_c2; return; fi
    dc=$(T dc); : > "$dc"
    say "== Find C2 on $HOST: watching connections for 30 seconds..."
    [ -n "$LEARN" ] && learn c2
    dc_i=0
    while [ "$dc_i" -lt 6 ]; do
        conns | awk -F'|' -v n="$dc_i" '{print n "|" $0}' >> "$dc"
        dc_i=$((dc_i + 1)); [ "$dc_i" -lt 6 ] && sleep 5
    done
    # also: DNS names asked for, a quick look at what the box resolves
    awk -F'|' '$5 !~ /^(127\.|::1)/ {k = $2 "|" $3 "|" $4 "|" $5 "|" $6; if (!((k, $1) in seen)) {seen[k, $1] = 1; c[k]++}} END {for (k in c) print c[k] "|" k}' "$dc" | sort -t'|' -k1,1nr > "$dc.sum"
    if [ ! -s "$dc.sum" ]; then say "  No program talked to another machine in those 30 seconds."; rm -f "$dc" "$dc.sum"; return 0; fi
    say "  seen  program (pid, account)  ->  address:port   [who signed the program]"
    while IFS='|' read -r dc_n dc_c dc_p dc_u dc_r dc_o; do
        dc_e=$(exe_of "$dc_p"); dc_s=''; [ -n "$dc_e" ] && dc_s=$(sig_of "$dc_e")
        dc_x=''
        outside "$dc_r" && dc_x=' <- outside your networks'
        if sig_bad "$dc_s"; then dc_x="$dc_x <- NOT SIGNED"; fi
        [ -n "$dc_e" ] && odd_path "$dc_e" && dc_x="$dc_x <- runs from a temporary or hidden folder"
        case "$dc_c" in bash|sh|zsh|ksh|python*|Python|perl*|ruby|osascript|nc|ncat|socat|php|curl|wget) dc_x="$dc_x <- shell or script tool" ;; esac
        say "  $dc_n/6  $dc_c ($dc_p, $dc_u)  ->  $dc_r:$dc_o   [${dc_s:-?}]$dc_x"
        if [ -n "$dc_e" ] && [ -n "$dc_x" ]; then say "        program file: $dc_e"; fi
    done < "$dc.sum" > "$dc.out"
    sanitize < "$dc.out" | first 60
    dc_f=0
    grep -q -E 'NOT SIGNED|temporary or hidden|shell or script tool' "$dc.out" && dc_f=1
    rm -f "$dc.out"
    rm -f "$dc" "$dc.sum"
    say ""
    if [ "${dc_f:-0}" = 1 ]; then
        say "  Lines marked <- are the ones to check first. 6/6 means the connection stayed open the whole time."
        nxt "look at the program: ps -p <pid> -o pid,ppid,user,lstart,command ; lsof -p <pid>. Save it (choice 5), trace the address (4), block it (8)."
    else say "  Nothing unsigned, hidden or shell-like is calling out. Apple's own services and signed apps are normal."; fi
}

# ---------------------------------------------------------------- trace an address
do_trace() {
    need_root; mac_version
    dt_a=$1
    valid_ip "$dt_a" || { say "Usage: sh mac30.sh trace <IPv4 address>"; return 1; }
    say "== Trace of $dt_a on $HOST   $(date)"
    is_protected "$dt_a" && say "  NOTE: $dt_a is on your protected list (scoring engine or Black Team). Never block it."
    outside "$dt_a" && say "  $dt_a is OUTSIDE your networks ($OURNETS)."
    dt_e=$(printf '%s' "$dt_a" | sed 's/\./\\./g')
    say "  Connections right now:"
    { if [ "$OS" = mac ]; then lsof -nP +c 0 -i "@$dt_a" 2>/dev/null | awk 'NR > 1 {print "    " $1 " (pid " $2 ", " $3 ") " $9 " " $10}'; else cros_conn_lines | grep -F "$dt_a" | sed 's/^/    /'; fi; } | sort -u | first 15 | sanitize | grep . || say "    none"
    say "  Logins (last):"
    last 2>/dev/null | grep -F "$dt_a" | first 8 | ind | sed 's/^/  /' | grep . || say "    none recorded"
    say "  Log files that mention it (first and last line of each):"
    for dt_f in /var/log/system.log /var/log/secure.log /var/log/install.log /var/log/apache2/access_log /var/log/apache2/error_log /var/log/appfirewall.log /var/log/messages /var/log/secure /var/log/net.log /usr/local/var/log/nginx/access.log /opt/homebrew/var/log/nginx/access.log; do
        [ -f "$dt_f" ] || continue
        dt_n=$(grep -c -E "(^|[^0-9])$dt_e([^0-9]|\$)" "$dt_f" 2>/dev/null)
        [ "${dt_n:-0}" -gt 0 ] || continue
        say "    $dt_f: $dt_n line(s)"
        grep -E "(^|[^0-9])$dt_e([^0-9]|\$)" "$dt_f" | sed -n '1p;$p' | cut -c1-200 | sanitize | sed 's/^/      /'
    done
    if [ "$OS" = mac ] && have log && [ "$VNUM" -ge 1012 ]; then
        say "  System log database, last 3 hours (this can take a minute):"
        tmo 90 log show --last 3h --style compact --predicate "eventMessage CONTAINS \"$dt_a\"" 2>/dev/null | grep -v -E '^(Timestamp|Filtering|Skipping|=====)' | grep . > "$(T dt)"
        dt_n=$(grep -c . "$(T dt)")
        say "    $dt_n line(s)"
        { head -4 "$(T dt)"; [ "$dt_n" -gt 8 ] && say "    ..."; [ "$dt_n" -gt 4 ] && tail -n 4 "$(T dt)"; } | cut -c1-220 | sanitize | sed 's/^/      /'
        rm -f "$(T dt)"
    fi
    grep -q "^$dt_a " "$VAULT/blocked.txt" 2>/dev/null && say "  You blocked it: $(grep "^$dt_a " "$VAULT/blocked.txt" | first 1)"
    return 0
}

# ---------------------------------------------------------------- evidence
# Copy a suspicious file (or the program behind a process ID) into the vault with
# its fingerprint and who signed it. The original is not touched. This is what you
# need for the incident report, before cleaning up.
do_evidence() {
    need_root; mac_version
    de_s=$1
    [ -n "$de_s" ] || { say "Usage: sh mac30.sh evidence <file, or a process ID>"; return 1; }
    de_i=''
    case "$de_s" in *[!0-9]*) ;; *) de_i=$de_s
        if [ "$OS" = mac ]; then de_s=$(exe_of "$de_i"); else de_s=$(readlink "/proc/$de_i/exe" 2>/dev/null); fi
        [ -n "$de_s" ] || { say "No program file found for process $de_i."; return 1; } ;;
    esac
    [ -e "$de_s" ] || { say "No such file: $de_s"; return 1; }
    de_d="$VAULT/evidence"; mkdir -p "$de_d"; chmod 700 "$de_d"
    de_n="$de_d/${TS}_$(basename "$de_s" | tr -c 'A-Za-z0-9._-' '_')"
    if [ -d "$de_s" ]; then tar -czf "$de_n.tar.gz" "$de_s" 2>/dev/null; de_c="$de_n.tar.gz"; else cp -p "$de_s" "$de_n" 2>/dev/null; chmod 400 "$de_n" 2>/dev/null; de_c=$de_n; fi
    [ -e "$de_c" ] || { say "Could not copy $de_s."; return 1; }
    {
        say "Evidence saved $(now_utc) on $HOST by ${SUDO_USER:-root}"
        say "Original: $de_s"
        say "Copy:     $de_c"
        say "SHA-256:  $(hashf "$de_c")"
        say "Owner and mode: $(fowner "$de_s")"
        say "Changed:  $(if [ "$OS" = mac ]; then stat -f 'modified %Sm, status changed %Sc, created %SB' "$de_s" 2>/dev/null; else stat -c 'modified %y, status changed %z' "$de_s" 2>/dev/null; fi)"
        have file && say "Kind:     $(file "$de_s" 2>/dev/null | cut -c1-200)"
        if [ "$OS" = mac ]; then
            say "Signed by: $(sig_of "$de_s")"
            say "Downloaded from (quarantine tag): $(xattr -p com.apple.quarantine "$de_s" 2>/dev/null || say none)"
            say "Where from: $(mdls -name kMDItemWhereFroms "$de_s" 2>/dev/null | tr -d '\n' | cut -c1-300)"
        fi
        if [ -n "$de_i" ]; then
            say "Process $de_i: $(ps -p "$de_i" -o pid=,ppid=,user=,lstart=,command= 2>/dev/null | cut -c1-300)"
            say "Its connections:"; { if [ "$OS" = mac ]; then lsof -nP -a -p "$de_i" -i 2>/dev/null; else cros_conn_lines | grep "pid=$de_i,"; fi; } | first 10
        fi
        if [ "$OS" = mac ]; then
            say "launchd jobs or cron lines that name it:"; { launch_files 2>/dev/null | while read -r de_p; do grep -l -F "$de_s" "$de_p" 2>/dev/null; done; cron_files 2>/dev/null | while read -r de_p; do grep -l -F "$de_s" "$de_p" 2>/dev/null; done; } | first 8
        else
            say "Service jobs, shell files or cron lines that name it:"; grep -l -F "$de_s" /etc/init/*.conf /usr/local/etc/init/*.conf /etc/cron.d/* /root/.bashrc /home/chronos/.bashrc /home/chronos/user/.bashrc 2>/dev/null | first 10
        fi
    } > "$de_n.info.txt" 2>/dev/null
    chmod 400 "$de_n.info.txt"
    sanitize < "$de_n.info.txt" | sed 's/^/  /'
    autonote "evidence saved: $de_s -> $de_c"
    say "Saved. The original is untouched. Now you can stop or remove it, and tell your lead."
}

# ---------------------------------------------------------------- notes, networks, protected addresses
do_note() {
    need_root
    if [ -z "$*" ]; then say "Usage: sh mac30.sh note \"what you did, and why\""; return 1; fi
    printf '%s  %s  %s: %s\n' "$(now_utc)" "$HOST" "${SUDO_USER:-root}" "$*" >> "$NOTES"
    chmod 600 "$NOTES"
    say "Saved in $NOTES:"
    tail -n 1 "$NOTES" | sed 's/^/  /'
    say "The next hunt shows it next to the changes, so everyone knows this one was yours."
}
do_notes() { need_root; if [ -s "$NOTES" ]; then sed 's/^/  /' "$NOTES"; else say "No notes yet. Write one: sh mac30.sh note \"what you did\""; fi; }
do_nets() {
    need_root
    if [ "$#" -eq 0 ]; then
        if [ -s "$VAULT/ournets.txt" ]; then say "Your networks: $(cat "$VAULT/ournets.txt")"
        else say "No networks saved. Example: sh mac30.sh nets 10.1.1.0/24 192.168.1.0/24"; fi
        return 0
    fi
    for dn_n in "$@"; do valid_ip "$dn_n" || { say "Not an IPv4 network: $dn_n (example: 10.1.1.0/24)"; return 1; }; done
    say "$*" > "$VAULT/ournets.txt"; chmod 600 "$VAULT/ournets.txt"
    say "Saved. Addresses outside $* are now marked in hunt, c2 and the login check."
}
do_protect() {
    need_root
    if [ "$#" -eq 0 ]; then
        say "== Protected addresses (block and kick will never touch these)"
        if [ -s "$PROTECT" ]; then sed 's/^/  /' "$PROTECT"; else
            say "  None yet. Add the scoring engine and the Black Team box from the packet:"
            say "  sh mac30.sh protect <address> [<address> ...]   (example address only: 192.168.1.3)"
        fi
        why "a block that hits the scoring engine costs every service check, and touching the"
        say "        Black Team box can lock you out of your own environment."
        return 0
    fi
    for dp_a in "$@"; do
        valid_ip "$dp_a" || { say "  skipped $dp_a: not an IPv4 address or network"; continue; }
        grep -q "^$dp_a " "$PROTECT" 2>/dev/null && { say "  $dp_a is already protected"; continue; }
        printf '%s added %s\n' "$dp_a" "$(now_utc)" >> "$PROTECT"
        say "  protected: $dp_a"
    done
    chmod 600 "$PROTECT" 2>/dev/null
    autonote "protected from blocks: $*"
}
do_unprotect() {
    need_root
    for dp_a in "$@"; do
        [ -s "$PROTECT" ] || break
        grep -v "^$dp_a " "$PROTECT" > "$PROTECT.new.$$"; mv "$PROTECT.new.$$" "$PROTECT"
        say "  no longer protected: $dp_a"
    done
}

# ---------------------------------------------------------------- macOS: block and unblock an address
# macOS has two firewalls. The application firewall (System Settings) only decides
# which PROGRAMS may accept connections. Blocking an ADDRESS needs pf, the packet
# filter. The blocks live in their own pf "anchor", so Apple's rules stay untouched.
PF_FILE=/etc/pf.anchors/mac30
pf_quiet() { grep -v -E 'ALTQ|^$|pf already enabled|pfctl: Use of -f option|could result in flushing|present in the main ruleset|Token :|pf enabled|See /etc/pf.conf for further details'; }
LOCKF="$VAULT/lockdown_$HOST.conf"
lock_get() { sed -n "s/^$1=//p" "$LOCKF" 2>/dev/null | first 1; }
lock_on() { [ -s "$LOCKF" ]; }
pf_write() {   # write the anchor from the saved block list and, when it is on, the lockdown
    {
        say "# Rules set by mac30.sh on $(now_utc). Change them with: mac30.sh block / unblock / lockdown"
        pw_l=$(blocked_list | tr '\n' ' '); pw_s=''
        lock_on && pw_s="$(protected_list | tr '\n' ' ')"
        # tables first, then the rules
        [ -n "$pw_l" ] && say "table <mac30_blocked> persist { $pw_l}"
        [ -n "$pw_s" ] && say "table <mac30_safe> persist { $pw_s}"
        if [ -n "$pw_l" ]; then
            say "block drop quick from <mac30_blocked> to any"
            say "block drop quick from any to <mac30_blocked>"
        fi
        if lock_on; then
            pw_t=$(lock_get TCP); pw_u=$(lock_get UDP)
            say "# lockdown: only the named ports come in. The first rule that fits a packet decides (quick)."
            say "pass quick on lo0 all"
            [ -n "$pw_s" ] && { say "pass in quick from <mac30_safe> to any flags any keep state"; say "pass out quick from any to <mac30_safe> flags any keep state"; }
            pw_c=$(lock_get ADMIN); [ -n "$pw_c" ] && say "pass in quick proto tcp from $pw_c to any port 22 flags any keep state"
            [ -n "$pw_t" ] && say "pass in quick proto tcp from any to any port { $(printf '%s' "$pw_t" | tr ' ' ',') } flags any keep state"
            [ -n "$pw_u" ] && say "pass in quick proto udp from any to any port { $(printf '%s' "$pw_u" | tr ' ' ',') } keep state"
            [ "$(lock_get PING)" = yes ] && say "pass in quick inet proto icmp all icmp-type echoreq keep state"
            say "pass quick inet6 proto icmp6 all keep state"
            say "pass in quick proto udp from any port 67 to any port 68"
            if [ "$(lock_get OUT)" = strict ]; then
                say "# outbound: only your networks, the protected addresses, and DNS, DHCP and time"
                for pw_n in $OURNETS; do say "pass out quick inet from any to $pw_n flags any keep state"; done
                say "pass out quick proto { tcp, udp } from any to any port 53 keep state"
                say "pass out quick proto udp from any to any port { 67, 123 } keep state"
                say "pass out quick inet proto icmp all keep state"
                say "block return out quick all"
            else
                say "pass out quick all flags any keep state"
            fi
            say "block drop in quick all"
        fi
    } > "$PF_FILE"
    chmod 644 "$PF_FILE"
}
pf_hook() {   # make /etc/pf.conf load the anchor (the original is saved in the vault first)
    grep -q '^anchor "mac30"' /etc/pf.conf 2>/dev/null && return 0
    [ -f /etc/pf.conf ] || { say "  /etc/pf.conf is missing: cannot set a block."; return 1; }
    [ -f "$VAULT/pf.conf.before-mac30" ] || cp -p /etc/pf.conf "$VAULT/pf.conf.before-mac30"
    ph=$(T ph)
    if grep -q '^anchor "com.apple/\*"' /etc/pf.conf; then
        awk '/^anchor "com.apple\/\*"/ && !d {print "anchor \"mac30\""; d = 1} {print}' /etc/pf.conf > "$ph"
    else cat /etc/pf.conf > "$ph"; say 'anchor "mac30"' >> "$ph"; fi
    say 'load anchor "mac30" from "/etc/pf.anchors/mac30"' >> "$ph"
    if pfctl -n -f "$ph" >/dev/null 2>&1; then cat "$ph" > /etc/pf.conf; rm -f "$ph"; return 0; fi
    say "  The new /etc/pf.conf did not pass the test (pfctl -n). Nothing was changed. The error:"
    pfctl -n -f "$ph" 2>&1 | pf_quiet | ind; rm -f "$ph"; return 1
}
pf_apply() {
    pf_write
    pf_hook || return 1
    pfctl -f /etc/pf.conf 2>&1 | pf_quiet | ind
    pfctl -E 2>&1 | pf_quiet | ind
    pf_on
}
do_block() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_block "$@"; return; fi
    if [ "$#" -eq 0 ]; then
        if [ -n "$(blocked_list)" ] || lock_on; then pf_apply && say "In force again. Blocks: $(blocked_list | tr '\n' ' ')   Lockdown: $(if lock_on; then say on; else say off; fi)"
        else say "Usage: sh mac30.sh block <address> [<address> ...]   (no address: puts the saved blocks back)"; fi
        return 0
    fi
    [ -n "$LEARN" ] && learn block
    for db_a in "$@"; do
        valid_ip "$db_a" || { say "  skipped $db_a: not an IPv4 address or network"; continue; }
        if is_protected "$db_a"; then say "  REFUSED: $db_a is (or contains) a protected address. Blocking the scoring engine or the Black Team box costs points."; continue; fi
        for db_m in $(ifconfig 2>/dev/null | awk '/inet / {print $2}') $(route -n get default 2>/dev/null | awk '/gateway:/ {print $2}'); do
            if in_net "$db_m" "$db_a"; then say "  REFUSED: $db_a covers $db_m, which is this box or its gateway."; continue 2; fi
        done
        if [ -n "$SSH_CLIENT" ] && in_net "${SSH_CLIENT%% *}" "$db_a"; then say "  REFUSED: $db_a is the address you are logged in from."; continue; fi
        grep -q "^$db_a " "$VAULT/blocked.txt" 2>/dev/null || printf '%s blocked %s by %s\n' "$db_a" "$(now_utc)" "${SUDO_USER:-root}" >> "$VAULT/blocked.txt"
        chmod 600 "$VAULT/blocked.txt"
        if pf_apply; then
            pfctl -k "$db_a" >/dev/null 2>&1; pfctl -k 0.0.0.0/0 -k "$db_a" >/dev/null 2>&1
            say "  BLOCKED in and out: $db_a   (its open connections were cut)"
            autonote "blocked $db_a"
        else say "  The block for $db_a is saved, but pf did not turn on. Check: pfctl -s info"; fi
    done
    say "  In force now: $(pfctl -a mac30 -t mac30_blocked -T show 2>/dev/null | tr -s ' \n' ' ')"
    say "  A block lasts until you unblock it. After a reboot, run: sudo sh mac30.sh block   (pf does not turn itself on at boot)"
}
do_unblock() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_unblock "$@"; return; fi
    [ "$#" -gt 0 ] || { say "Usage: sh mac30.sh unblock <address>   Blocked now: $(blocked_list | tr '\n' ' ')"; return 0; }
    for du_a in "$@"; do
        if grep -q "^$du_a " "$VAULT/blocked.txt" 2>/dev/null; then
            grep -v "^$du_a " "$VAULT/blocked.txt" > "$VAULT/blocked.txt.new.$$"; mv "$VAULT/blocked.txt.new.$$" "$VAULT/blocked.txt"
            say "  unblocked: $du_a"; autonote "unblocked $du_a"
        else say "  $du_a was not blocked by this script."; fi
    done
    pf_write
    pfctl -a mac30 -f "$PF_FILE" 2>&1 | pf_quiet | ind
    [ -n "$(blocked_list)" ] || lock_on || pfctl -a mac30 -F all >/dev/null 2>&1
    say "  Still blocked: $(blocked_list | tr '\n' ' ')"
}
# ---------------------------------------------------------------- macOS: lockdown
# Only the ports you name can be reached. Red team says it themselves: what stops
# them is a box that lets in only the scored services, and lets nothing call home.
lock_off() {
    rm -f "$LOCKF" "$LOCKF.pending"
    pf_write
    if [ -s "$PF_FILE" ] && grep -q -v '^#' "$PF_FILE"; then pfctl -a mac30 -f "$PF_FILE" 2>&1 | pf_quiet | ind; else pfctl -a mac30 -F all >/dev/null 2>&1; fi
}
lock_revert() {   # undo a lockdown nobody confirmed: back to the one before it, or to none
    rm -f "$LOCKF.pending"
    if [ -s "$LOCKF.old" ]; then mv "$LOCKF.old" "$LOCKF"; pf_write; pfctl -a mac30 -f "$PF_FILE" 2>&1 | pf_quiet | ind
    else rm -f "$LOCKF.old"; lock_off; fi
}
lock_ports() {   # keep only port numbers 1-65535, one space between them
    for lp in $(printf '%s' "$1" | tr ',;/' '   ' | tr -cd '0-9 \n'); do
        case "$lp" in ''|*[!0-9]*) continue ;; esac
        [ "$lp" -ge 1 ] && [ "$lp" -le 65535 ] && printf '%s ' "$lp"
    done | sed 's/ $//'
}
do_lockdown() {
    need_root; mac_version
    if [ "$OS" != mac ]; then
        say "Chrome OS already drops everything that comes in, except the ports its own services open (the hunt lists them under \"Ports the firewall lets in\")."
        say "To close one of those: stop the service (menu 14), or by hand: iptables -S INPUT ; iptables -D INPUT <the rule>"
        return 0
    fi
    say "== Lock the firewall down on $HOST: only the ports you name can be reached"
    [ -n "$LEARN" ] && learn lockdown
    if lock_on; then
        say "  Lockdown is ON.   In: tcp $(lock_get TCP)  udp $(lock_get UDP)  ping $(lock_get PING)   Out: $(lock_get OUT)"
        pf_on || say "  !! but pf is OFF (a reboot, or someone turned it off): the rules are not in force. Choose 2 to put them back."
        say "   1  Turn the lockdown off      2  Put it back in force (after a reboot)      3  Set it up again with other ports      Enter  Back"
        ask "Choice:"
        case "$ANS" in
            1) lock_off; say "  Lockdown is off. Your address blocks, if any, stay."; autonote "lockdown turned off"; return 0 ;;
            2) pf_apply && say "  In force."; return 0 ;;
            3) ;;
            *) return 0 ;;
        esac
    fi
    say "  Coming IN, only this is allowed: the ports you type now, your protected addresses (P), and ping if you keep it."
    say "  Everything else that comes in is dropped: a new backdoor port does not answer any more."
    say "  RULE: a scored port you forget goes RED. Have the packet's service list in front of you."
    say "  Listening right now (a hint, not the answer; a backdoor listens too):"
    listen_table | awk -F'|' '$2 !~ /^(127\.0\.0\.1|\[::1\]):/ {n = $2; sub(/.*:/, "", n); print $1 " " n " " $3}' | sort -u | first 30 | while read -r dl_x dl_n dl_c; do
        dl_h=$(port_hint "$dl_n"); say "    $dl_x $dl_n  $dl_c${dl_h:+   = $dl_h}"
    done | sanitize
    ask "  TCP ports to let in, with spaces between them (example: 22 80 443). Enter = none:"
    dl_t=$(lock_ports "$ANS")
    ask "  UDP ports to let in (example: 53). Enter = none:"
    dl_u=$(lock_ports "$ANS")
    dl_p=yes
    ask "  Ping: many scoring engines ping the box, so ping stays allowed. Type no only if your lead says ping is not scored (anything else keeps ping):"
    [ "$ANS" = no ] && dl_p=no
    dl_o=open
    say ""
    say "  Going OUT: right now this Mac may connect to anything. An agent on the box needs that to call home."
    if [ -n "$OURNETS" ]; then
        say "  Strict means: out only to your networks ($OURNETS) and the protected addresses, plus DNS, DHCP and time."
        say "  With strict, updates, downloads and the fresh-copy choice stop working until you turn the lockdown off."
        yes_ask "  Limit what goes OUT too (strict)?" && dl_o=strict
    else
        say "  To limit that too, save your networks first (menu N), then run this again. For now outbound stays open."
    fi
    dl_a=''
    if [ -n "$SSH_CLIENT" ]; then dl_a=${SSH_CLIENT%% *}; valid_ip "$dl_a" || dl_a=''; fi
    if [ -z "$dl_t" ] && [ -z "$dl_u" ] && [ -z "$(protected_list)" ]; then
        say ""; say "  You named no port and no protected address: NOTHING could reach this box."
        yes_ask "  Is that really what you want?" || { say "  Nothing was changed."; return 0; }
    fi
    cp -p "$LOCKF" "$LOCKF.old" 2>/dev/null
    { say "TCP=$dl_t"; say "UDP=$dl_u"; say "PING=$dl_p"; say "OUT=$dl_o"; say "ADMIN=$dl_a"; } > "$LOCKF"; chmod 600 "$LOCKF"
    pf_write
    say ""; say "  The rules (first match decides):"; grep -v '^#' "$PF_FILE" | ind | sed 's/^/  /'
    [ -n "$dl_a" ] && say "  (Your own SSH session from $dl_a is let in, so you do not cut yourself off.)"
    if ! pfctl -n -a mac30 -f "$PF_FILE" >/dev/null 2>&1; then
        say "  pf does not accept these rules. Nothing was changed. The error:"; pfctl -n -a mac30 -f "$PF_FILE" 2>&1 | pf_quiet | ind
        rm -f "$LOCKF"; [ -f "$LOCKF.old" ] && mv "$LOCKF.old" "$LOCKF"; pf_write; return 1
    fi
    if ! yes_ask "  Turn the lockdown on?"; then
        rm -f "$LOCKF"; [ -f "$LOCKF.old" ] && mv "$LOCKF.old" "$LOCKF"; pf_write; say "  Nothing was changed."; return 0
    fi
    dl_w=${LOCKWAIT:-120}; case "$dl_w" in ''|*[!0-9]*) dl_w=120 ;; esac
    : > "$LOCKF.pending"
    # safety net: if nobody confirms (you got cut off, or a scored service went red), the lockdown removes itself
    ( trap '' HUP INT; sleep "$dl_w"; if [ -f "$LOCKF.pending" ]; then lock_revert; autonote "lockdown removed itself: nobody typed keep within $dl_w seconds"; fi ) </dev/null >/dev/null 2>&1 &
    if ! pf_apply; then say "  pf did not turn on. Nothing new is in force."; lock_revert; return 1; fi
    say ""
    say "  LOCKDOWN IS ON. Check the scoreboard and every scored service NOW."
    say "  If you type nothing, it removes itself in $dl_w seconds. That is the safety net."
    ask "  All good? Type keep to keep it (anything else removes it now):"
    if [ "$ANS" = keep ] && [ -f "$LOCKF.pending" ]; then
        rm -f "$LOCKF.pending" "$LOCKF.old"
        say "  Kept. In: tcp ${dl_t:-none}  udp ${dl_u:-none}  ping $dl_p   Out: $dl_o"
        say "  After a reboot pf is off again: run   sudo sh mac30.sh block   (it puts blocks and lockdown back). The hunt reminds you."
        autonote "lockdown on: in tcp ${dl_t:-none} udp ${dl_u:-none} ping $dl_p, out $dl_o"
    elif [ "$ANS" = keep ]; then
        say "  Too late: the $dl_w seconds were over and it already removed itself. Run this choice again."
    else
        if [ -s "$LOCKF.old" ]; then lock_revert; say "  Removed. The lockdown you had before is back."; else lock_revert; say "  Removed. Nothing is limited now."; fi
    fi
}

# Put the packet filter back the way it was at the start of the game.
do_fwrestore() {
    need_root; mac_version
    [ "$OS" = mac ] || { say "On Chrome OS the blocks are plain iptables rules: sudo sh mac30.sh unblock <address>, or reboot."; return 0; }
    fr_s="$VAULT/pf.conf.before-mac30"; [ -f "$fr_s" ] || fr_s="$VAULT/pf.conf.start"
    [ -f "$fr_s" ] || { say "No saved copy of /etc/pf.conf in the vault. Nothing to put back."; return 0; }
    say "This puts /etc/pf.conf back from $fr_s, removes every block and the lockdown set by this script, and reloads pf."
    yes_ask "Go ahead?" || return 0
    cp /etc/pf.conf "$VAULT/pf.conf.replaced_$TS" 2>/dev/null
    cat "$fr_s" > /etc/pf.conf
    pfctl -a mac30 -F all >/dev/null 2>&1
    : > "$VAULT/blocked.txt"; rm -f "$PF_FILE" "$LOCKF" "$LOCKF.pending"
    pfctl -f /etc/pf.conf 2>&1 | pf_quiet | ind
    say "Done. The rules in force now:"; pfctl -sr 2>&1 | pf_quiet | ind
    autonote "packet filter put back from $fr_s; all blocks removed"
}

# ---------------------------------------------------------------- macOS: harden, one step at a time
UNDO="$VAULT/undo_harden.txt"
undo_add() { say "$*" >> "$UNDO"; chmod 600 "$UNDO"; }
h_step() { say ""; say "-- Step $1: $2"; }
sshd_dropin() {   # where an extra sshd setting goes so that it wins
    if grep -q -i -E '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then say /etc/ssh/sshd_config.d/000-mac30.conf; else say ''; fi
}
do_harden() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_harden; return; fi
    say "== Harden $HOST, one step at a time. Each step says what it changes and asks first."
    say "   Every change is written down, so undo-harden can put it back (menu, or: sudo sh mac30.sh undo-harden)."
    say "   RULE: never turn off something that is scored. If unsure, skip the step and ask your lead."
    [ -n "$LEARN" ] && learn harden

    h_step 1 "Guest account and guest file sharing"
    if guest_on || [ "$(defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess 2>/dev/null)" = 1 ]; then
        say "   Now: the guest account or guest access to shared folders is ON. Guests need no password."
        if yes_ask "   Turn both off?"; then
            guest_on && undo_add "defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool YES"
            defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool NO
            if [ "$VNUM" -ge 1013 ]; then sysadminctl -guestAccount off >/dev/null 2>&1; sysadminctl -smbGuestAccess off >/dev/null 2>&1; sysadminctl -afpGuestAccess off >/dev/null 2>&1
            else defaults write /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess -bool NO; fi
            say "   Done: guest account off, guest access to shares off."; autonote "harden: guest account and guest sharing off"
        fi
    else say "   Already off."; fi

    h_step 2 "Automatic login"
    ha_u=$(autologin_user)
    if [ -n "$ha_u" ]; then
        say "   Now: this Mac logs in as $ha_u by itself at every boot, and keeps that password in /etc/kcpassword (only scrambled)."
        say "   This cannot be undone by the script (turning it back on needs the password)."
        if yes_ask "   Turn automatic login off?"; then
            defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null
            [ "$VNUM" -ge 1013 ] && sysadminctl -autologin off >/dev/null 2>&1
            rm -f /etc/kcpassword
            say "   Done. Change the password of $ha_u too (menu 11): it was readable in /etc/kcpassword."; autonote "harden: automatic login off (was $ha_u)"
        fi
    else say "   Already off."; fi

    h_step 3 "Application firewall"
    if alf_on; then say "   Already on."
    else
        say "   Now: off. Turning it on makes macOS ask, per program, whether it may accept connections."
        say "   DANGER for scored services: a server program that is not Apple's (a web or database server from Homebrew)"
        say "   gets BLOCKED when nobody clicks Allow. So this step first allows the programs that are listening now."
        hf=$(T hf); : > "$hf"
        listen_table | awk -F'|' '$3 != "launchd" && $2 !~ /^(127\.0\.0\.1|\[::1\]):/ {print $5 "|" $3}' | sort -u | while IFS='|' read -r hf_i hf_c; do
            hf_p=$(exe_of "$hf_i"); [ -n "$hf_p" ] || continue
            [ "$(sig_of "$hf_p")" = apple ] && continue
            if odd_path "$hf_p"; then say "     NOT allowed (it runs from a temporary or hidden folder; check it first): $hf_p"; continue; fi
            case "$hf_c" in nc|ncat|netcat|socat|bash|sh|zsh|python*|Python|perl*|ruby|php) say "     NOT allowed (a bare listener or script tool; check it first): $hf_p"; continue ;; esac
            say "$hf_p" >> "$hf"
        done
        if [ -s "$hf" ]; then sort -u "$hf" | sed 's/^/     allow: /' | sanitize; else say "     (only Apple's own programs are listening; macOS allows those by itself)"; fi
        if yes_ask "   Allow those and turn the firewall on?"; then
            sort -u "$hf" | while read -r hf_p; do "$ALF" --add "$hf_p" >/dev/null 2>&1; "$ALF" --unblockapp "$hf_p" >/dev/null 2>&1; done
            "$ALF" --setallowsigned on >/dev/null 2>&1
            "$ALF" --setglobalstate on >/dev/null 2>&1
            "$ALF" --setloggingmode on >/dev/null 2>&1
            undo_add "$ALF --setglobalstate off"
            if alf_on; then say "   Done: firewall on. Check your scored services NOW. If one stopped answering: $ALF --add <program> ; $ALF --unblockapp <program>"
            else say "   It did not turn on. By hand: System Settings > Network > Firewall."; fi
            autonote "harden: application firewall on"
        fi
        rm -f "$hf"
    fi
    if alf_on && ! "$ALF" --getstealthmode 2>/dev/null | grep -E -q -i '( is on|mode on|enabled)'; then
        say "   Stealth mode is off. Stealth mode stops the Mac answering ping."
        say "   ONLY turn it on if this box is NOT scored with ping (ask your lead): a box that does not answer ping can count as DOWN."
        if yes_ask "   Turn stealth mode on?"; then "$ALF" --setstealthmode on >/dev/null 2>&1; undo_add "$ALF --setstealthmode off"; say "   Done."; autonote "harden: firewall stealth mode on"; fi
    fi

    h_step 4 "SSH server: no root login, no empty passwords"
    hs_v=$(sshd_view 2>/dev/null)
    if printf '%s\n' "$hs_v" | grep -q -i '^permitrootlogin no' && printf '%s\n' "$hs_v" | grep -q -i '^permitemptypasswords no'; then say "   Already set."
    else
        say "   Now: $(printf '%s\n' "$hs_v" | grep -i -E '^(permitrootlogin|permitemptypasswords)' | tr '\n' ' ')"
        say "   If a scored check logs in over SSH AS ROOT, skip this step."
        if yes_ask "   Set PermitRootLogin no and PermitEmptyPasswords no?"; then
            hs_d=$(sshd_dropin)
            if [ -n "$hs_d" ]; then
                printf '%s\n' '# set by mac30.sh' 'PermitRootLogin no' 'PermitEmptyPasswords no' > "$hs_d"; chmod 644 "$hs_d"
                if sshd -t 2>/dev/null; then undo_add "rm -f $hs_d"; say "   Done: $hs_d. New SSH logins use it at once (macOS starts sshd fresh for each login)."
                else rm -f "$hs_d"; say "   sshd -t found an error, so the file was removed again. Nothing changed."; fi
            else
                cp -p /etc/ssh/sshd_config "$VAULT/sshd_config.before-mac30_$TS"
                { printf '%s\n' '# set by mac30.sh' 'PermitRootLogin no' 'PermitEmptyPasswords no'; cat "$VAULT/sshd_config.before-mac30_$TS"; } > /etc/ssh/sshd_config
                if sshd -t 2>/dev/null; then undo_add "cp $VAULT/sshd_config.before-mac30_$TS /etc/ssh/sshd_config"; say "   Done: two lines added at the top of /etc/ssh/sshd_config (the first value wins)."
                else cat "$VAULT/sshd_config.before-mac30_$TS" > /etc/ssh/sshd_config; say "   sshd -t found an error, so the old file was put back. Nothing changed."; fi
            fi
            autonote "harden: sshd PermitRootLogin no, PermitEmptyPasswords no"
        fi
    fi

    h_step 5 "Log every sudo command"
    if sudo -V 2>/dev/null | grep -q 'Log when a command is allowed by sudoers'; then say "   Already on."
    elif grep -q -r 'log_allowed' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
        say "   Now: this macOS does NOT log allowed sudo commands (Defaults !log_allowed). With it on, the log shows what red team ran as root."
        if yes_ask "   Turn sudo logging on?"; then
            hl=$(T hl); printf '%s\n' '# set by mac30.sh' 'Defaults log_allowed' > "$hl"
            if visudo -c -f "$hl" >/dev/null 2>&1; then
                cp "$hl" /etc/sudoers.d/mac30; chown root:wheel /etc/sudoers.d/mac30; chmod 440 /etc/sudoers.d/mac30
                if visudo -c >/dev/null 2>&1; then undo_add "rm -f /etc/sudoers.d/mac30"; say "   Done. See them: menu 25 (Logs) > sudo."; autonote "harden: sudo logging on (/etc/sudoers.d/mac30)"
                else rm -f /etc/sudoers.d/mac30; say "   visudo found a problem, so the file was removed again. Nothing changed."; fi
            else say "   This sudo does not know that setting. Nothing changed."; fi
            rm -f "$hl"
        fi
    else say "   This sudo logs commands by default."; fi

    h_step 6 "Old and risky sharing services"
    hr_n=0
    for hr_k in telnet ftp tftp uucp rae afp; do
        hr_r=$(printf '%s\n' "$SHARE_LIST" | grep "^$hr_k|"); hr_l=$(printf '%s' "$hr_r" | cut -d'|' -f2); hr_p=$(printf '%s' "$hr_r" | cut -d'|' -f3); hr_t=$(printf '%s' "$hr_r" | cut -d'|' -f4)
        [ "$(share_state "$hr_l")" = on ] || continue
        hr_n=$((hr_n + 1))
        say "   ON: $hr_t"
        if yes_ask "   Turn it off? (skip if it is scored)"; then
            svc_off "$hr_l" "$hr_p"; undo_add "launchctl enable system/$hr_l; launchctl bootstrap system $hr_p"
            say "   Done: $hr_t is off."; autonote "harden: $hr_t off"
        fi
    done
    [ "$hr_n" = 0 ] && say "   None of telnet, FTP, TFTP, UUCP, Remote Apple Events or AFP is on."
    if [ -f /Library/Preferences/com.apple.VNCSettings.txt ]; then
        say "   A VNC password is set for Screen Sharing (old style, only scrambled on disk)."
        if yes_ask "   Turn the VNC password off? (Screen Sharing with a Mac account and password keeps working)"; then
            "$KICK" -configure -clientopts -setvnclegacy -vnclegacy no >/dev/null 2>&1
            mv /Library/Preferences/com.apple.VNCSettings.txt "$VAULT/VNCSettings.txt.removed_$TS" 2>/dev/null
            say "   Done."; autonote "harden: VNC legacy password off"
        fi
    fi

    h_step 7 "Gatekeeper"
    if spctl --status 2>/dev/null | grep -q disabled; then
        say "   Now: off. Downloaded programs run with no check."
        if yes_ask "   Turn Gatekeeper on?"; then
            spctl --global-enable >/dev/null 2>&1 || spctl --master-enable >/dev/null 2>&1
            if spctl --status 2>/dev/null | grep -q enabled; then undo_add "spctl --global-disable || spctl --master-disable"; say "   Done."; autonote "harden: Gatekeeper on"
            else say "   It did not turn on from here. On new macOS: System Settings > Privacy & Security > Allow applications from."; fi
        fi
    else say "   Already on."; fi

    h_step 8 "The root account"
    if root_enabled; then
        say "   Now: root has a password, so root can log in directly. A Mac normally has none: admins use sudo."
        say "   This cannot be undone by the script (the root password is removed). sudo keeps working."
        if yes_ask "   Turn the root login off?"; then
            dscl . -delete /Users/root AuthenticationAuthority 2>/dev/null; dscl . -create /Users/root Password '*' 2>/dev/null
            say "   Done."; autonote "harden: root login off"
        fi
    else say "   Already off (root has no password)."; fi

    h_step 9 "Home folders readable by everyone"
    hh=$(homes | cut -d'|' -f2 | grep -v -x -E '/var/root|/private/var/root|/Users/Shared' | while read -r hh_h; do fowner "$hh_h" | grep -q -E ' drwx(------|--x--x)' || say "$hh_h"; done)
    if [ -n "$hh" ]; then
        say "   Other accounts can list these home folders:"; printf '%s\n' "$hh" | sed 's/^/     /'
        say "   Skip this if a web server serves a Sites folder from a home folder."
        if yes_ask "   Close them to other accounts (chmod og-rwx)?"; then
            printf '%s\n' "$hh" | while read -r hh_h; do undo_add "chmod $(stat -f %Lp "$hh_h") '$hh_h'"; chmod og-rwx "$hh_h"; done
            say "   Done."; autonote "harden: home folders closed to other accounts"
        fi
    else say "   Already closed."; fi
    h_step 10 "IPv6"
    hv=$(T hv); : > "$hv"
    networksetup -listallnetworkservices 2>/dev/null | sed '1d' | grep -v '^\*' | while read -r hv_s; do
        [ -n "$hv_s" ] || continue
        hv_m=$(networksetup -getinfo "$hv_s" 2>/dev/null | sed -n 's/^IPv6: *//p' | first 1)
        case "$hv_m" in Off|'') ;; *) say "$hv_s" >> "$hv" ;; esac
    done
    if [ -s "$hv" ]; then
        say "   IPv6 is on for: $(tr '\n' ',' < "$hv" | sed 's/,$//; s/,/, /g')"
        say "   The address blocks of this script are IPv4. With IPv6 on, a machine on the same network can still reach this Mac over IPv6."
        say "   Skip this if the packet gives this box an IPv6 address, or a scored check uses one."
        if yes_ask "   Turn IPv6 off on those?"; then
            while read -r hv_s; do networksetup -setv6off "$hv_s" 2>/dev/null && undo_add "networksetup -setv6automatic '$hv_s'"; done < "$hv"
            say "   Done."; autonote "harden: IPv6 off"
        fi
    else say "   Already off on every network connection."; fi
    rm -f "$hv"

    say ""
    say "Hardening pass finished. Now: check every scored service, then run a hunt (menu 2)."
    say "NOT done on purpose: FileVault (a reboot would stop at a password screen), mass password changes, and turning"
    say "off SSH, Screen Sharing or File Sharing (they may be scored). Those are yours to decide: menu 11 and 14."
}
do_undo_harden() {
    need_root; mac_version
    [ -s "$UNDO" ] || { say "Nothing to undo: no hardening step has been recorded."; return 0; }
    say "== Undo the hardening steps (newest first)"
    awk '{l[NR] = $0} END {for (i = NR; i > 0; i--) print l[i]}' "$UNDO" > "$(T uh)"
    sed 's/^/  /' "$(T uh)"
    if yes_ask "Run these commands now?"; then
        while read -r uh_c; do sh -c "$uh_c" >/dev/null 2>&1; say "  ran: $uh_c"; done < "$(T uh)"
        mv "$UNDO" "$VAULT/undo_harden.done_$TS"; autonote "undo-harden: hardening steps put back"
        say "Done. Automatic login, the root password and a removed VNC password are not put back (they need the passwords)."
    fi
    rm -f "$(T uh)"
}

# ---------------------------------------------------------------- macOS: users and groups
user_exists() { dscl . -read "/Users/$1" UniqueID >/dev/null 2>&1; }
uid_of() { dscl . -read "/Users/$1" UniqueID 2>/dev/null | awk '{print $2}'; }
last_admin() {   # is $1 the only admin that is not locked?
    la_n=0
    for la_u in $(admin_members); do
        [ "$la_u" = root ] && continue
        [ "$la_u" = "$1" ] && continue
        account_off "$la_u" || la_n=$((la_n + 1))
    done
    [ "$la_n" = 0 ]
}
user_list() {
    say "   #  account            UID   admin  state     logged in   shell"
    ul_i=0
    for ul_u in $(people) root; do
        ul_i=$((ul_i + 1))
        ul_a=no; is_admin "$ul_u" && ul_a=YES
        ul_s=ok; account_off "$ul_u" && ul_s=LOCKED
        ul_w=no; who 2>/dev/null | awk -v u="$ul_u" '$1 == u {f = 1} END {exit !f}' && ul_w=YES
        printf '  %2s  %-18s %-5s %-6s %-9s %-11s %s\n' "$ul_i" "$ul_u" "$(uid_of "$ul_u")" "$ul_a" "$ul_s" "$ul_w" "$(dscl . -read "/Users/$ul_u" UserShell 2>/dev/null | awk '{print $2}')"
    done
}
pick_user() {   # pick_user "question" -> $PICK (empty = none)
    PICK=''
    ask "$1 Type the number or the account name (Enter = none):"
    [ -n "$ANS" ] || return 1
    case "$ANS" in
        *[!0-9]*) PICK=$ANS ;;
        *) pu_i=0; for pu_u in $(people) root; do pu_i=$((pu_i + 1)); [ "$pu_i" = "$ANS" ] && PICK=$pu_u; done ;;
    esac
    user_exists "$PICK" || { say "No such account: $ANS"; PICK=''; return 1; }
    return 0
}
# A lock has three parts, so no way of logging in is left: macOS marks the account disabled (no
# password login), its shell becomes /usr/bin/false, and its SSH key file is set aside (no key
# login). The old shell is kept in the vault. Unlock puts all three back.
lock_shell_file() { say "$VAULT/.shell_$(printf '%s' "$1" | tr -cd 'A-Za-z0-9._-')"; }
lock_home() {   # the home folder of an account, only when it is a normal one under /Users
    lh=$(dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: *//p' | first 1)
    case "$lh" in /Users/Shared|/Users/Shared/*) return 1 ;; /Users/?*) [ -d "$lh" ] && { say "$lh"; return 0; } ;; esac
    return 1
}
user_lock() {
    [ "$1" = root ] && { say "  root is not locked this way. Use the harden step \"The root account\" (menu 10)."; return 1; }
    [ "$1" = "${SUDO_USER:-}" ] && { say "  REFUSED: $1 is the account you are working from."; return 1; }
    if is_admin "$1" && last_admin "$1"; then say "  REFUSED: $1 is the last admin that is not locked. Make your team's admin first (menu 12)."; return 1; fi
    pwpolicy -u "$1" -disableuser >/dev/null 2>&1
    account_off "$1" || dscl . -append "/Users/$1" AuthenticationAuthority ';DisabledUser;' 2>/dev/null
    ul_s=$(dscl . -read "/Users/$1" UserShell 2>/dev/null | sed -n 's/^UserShell: *//p' | first 1)
    case "$ul_s" in
        ''|/usr/bin/false|/sbin/nologin|/usr/sbin/nologin) ;;
        *) ul_f=$(lock_shell_file "$1"); say "$ul_s" > "$ul_f"; chmod 600 "$ul_f"; dscl . -create "/Users/$1" UserShell /usr/bin/false 2>/dev/null ;;
    esac
    ul_k=''
    if ul_h=$(lock_home "$1"); then
        for ul_p in "$ul_h/.ssh/authorized_keys" "$ul_h/.ssh/authorized_keys2"; do
            [ -f "$ul_p" ] && [ ! -e "$ul_p.locked" ] && mv "$ul_p" "$ul_p.locked" 2>/dev/null && ul_k="$ul_k $ul_p.locked"
        done
    fi
    if account_off "$1"; then
        say "  LOCKED: $1 cannot log in (password or SSH key). Nothing was deleted. Unlock puts it back."
        [ -n "$ul_k" ] && say "  Its SSH key file was set aside:$ul_k"
        autonote "locked account $1"; return 0
    fi
    say "  Could not lock $1."; return 1
}
user_unlock() {
    pwpolicy -u "$1" -enableuser >/dev/null 2>&1
    account_off "$1" && dscl . -delete "/Users/$1" AuthenticationAuthority ';DisabledUser;' 2>/dev/null
    uu_f=$(lock_shell_file "$1")
    if [ -s "$uu_f" ]; then
        uu_s=$(first 1 < "$uu_f")
        case "$uu_s" in /*) [ -x "$uu_s" ] && dscl . -create "/Users/$1" UserShell "$uu_s" 2>/dev/null ;; esac
        rm -f "$uu_f"
    fi
    if uu_h=$(lock_home "$1"); then
        for uu_p in "$uu_h/.ssh/authorized_keys" "$uu_h/.ssh/authorized_keys2"; do
            [ -f "$uu_p.locked" ] && [ ! -e "$uu_p" ] && mv "$uu_p.locked" "$uu_p" 2>/dev/null
        done
    fi
    if account_off "$1"; then say "  Could not unlock $1."; return 1; fi
    say "  UNLOCKED: $1 can log in again (password, shell and SSH key file are back)."; autonote "unlocked account $1"
}
user_kick() {   # end every session and program of an account
    [ "$1" = "${SUDO_USER:-}" ] && { say "  REFUSED: $1 is the account you are working from."; return 1; }
    [ "$1" = root ] && { say "  REFUSED: ending every root program would stop the box. Kill one session instead: who ; ps -ax | grep sshd ; kill -9 <pid>"; return 1; }
    uk_i=$(uid_of "$1")
    launchctl bootout "user/$uk_i" >/dev/null 2>&1
    pkill -KILL -u "$1" >/dev/null 2>&1
    sleep 1
    uk_n=$(ps -axo user= 2>/dev/null | grep -c -x "$1")
    say "  $1: sessions ended, $uk_n program(s) still running."
    autonote "kicked $1 (ended sessions and programs)"
}
user_passwd() {
    say "  New password for $1. You are asked twice. Nothing shows while you type."
    say "  (The password goes straight to macOS: never into a command line, a file or the history.)"
    if passwd "$1"; then
        say "  Password changed for $1."
        say "  Note: the login keychain of $1 still has the old password. At the next login macOS may ask about it: choose \"Create New Keychain\"."
        fdesetup status 2>/dev/null | grep -q 'FileVault is On' && say "  FileVault is ON: the unlock screen at boot may still want the OLD password until $1 logs in once."
        autonote "password changed for $1"
    else say "  The password was NOT changed."; fi
}
do_ug() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_users; return; fi
    while :; do
        say ""
        say "== Users on $HOST"
        user_list
        say ""
        say "   1  New password for an account          4  Take admin rights away"
        say "   2  Lock an account (cannot log in)       5  Give admin rights"
        say "   3  Unlock an account                     6  Delete an account (home folder is kept)"
        say "   7  End an account's sessions (kick)      8  Show one account in full"
        say "   Enter  Back"
        say "   Before a password change: is the account used by a scored service? Check the packet. Change one, then test."
        ask "Choice:"
        case "$ANS" in
            1) pick_user "Which account gets a new password?" && user_passwd "$PICK" ;;
            2) pick_user "Which account do you want to LOCK?" && user_lock "$PICK" && { yes_ask "  End its sessions too?" && user_kick "$PICK"; } ;;
            3) pick_user "Which account do you want to unlock?" && user_unlock "$PICK" ;;
            4) pick_user "Take admin rights away from which account?" && {
                   if [ "$PICK" = "${SUDO_USER:-}" ]; then say "  REFUSED: that is the account you are working from."
                   elif last_admin "$PICK"; then say "  REFUSED: $PICK is the last admin that is not locked."
                   else dseditgroup -o edit -d "$PICK" -t user admin 2>&1 | ind; is_admin "$PICK" && say "  $PICK is still an admin (through another group?)." || { say "  $PICK is no longer an admin."; autonote "removed $PICK from the admin group"; }; fi; } ;;
            5) pick_user "Give admin rights to which account?" && { dseditgroup -o edit -a "$PICK" -t user admin 2>&1 | ind; is_admin "$PICK" && { say "  $PICK is now an admin."; autonote "added $PICK to the admin group"; }; } ;;
            6) pick_user "Which account do you want to DELETE?" && {
                   if [ "$PICK" = root ] || [ "$PICK" = "${SUDO_USER:-}" ]; then say "  REFUSED."
                   elif is_admin "$PICK" && last_admin "$PICK"; then say "  REFUSED: $PICK is the last admin that is not locked."
                   else
                       say "  Locking is safer: a deleted account cannot be brought back with its password. Delete only what red team made."
                       if yes_ask "  Delete $PICK (its home folder stays where it is)?"; then
                           mkdir -p "$VAULT/evidence"; dscl . -read "/Users/$PICK" > "$VAULT/evidence/${TS}_account_$PICK.txt" 2>/dev/null; chmod 400 "$VAULT/evidence/${TS}_account_$PICK.txt"
                           user_kick "$PICK" >/dev/null 2>&1
                           dseditgroup -o edit -d "$PICK" -t user admin >/dev/null 2>&1
                           if [ "$VNUM" -ge 1013 ]; then sysadminctl -deleteUser "$PICK" -keepHome >/dev/null 2>&1; fi
                           user_exists "$PICK" && dscl . -delete "/Users/$PICK" 2>/dev/null
                           if user_exists "$PICK"; then say "  Could not delete $PICK."; else say "  DELETED: $PICK. Its record was saved in $VAULT/evidence first."; autonote "deleted account $PICK (home folder kept)"; fi
                       fi
                   fi; } ;;
            7) pick_user "End the sessions of which account?" && user_kick "$PICK" ;;
            8) pick_user "Show which account?" && { dscl . -read "/Users/$PICK" 2>/dev/null | grep -v -E '^(JPEGPhoto|ShadowHashData|_writers_|dsAttrTypeNative:(ShadowHashData|KerberosKeys|HeimdalSRPKey|accountPolicyData|_writers))' | grep -v -E '^ [0-9a-f]{8} ' | cut -c1-200 | first 40 | ind; say "  Groups: $(id -Gn "$PICK" 2>/dev/null)"; say "  Last logins: $(last "$PICK" 2>/dev/null | first 3 | tr -s ' ' | tr '\n' ';')"; } ;;
            '') return 0 ;;
            *) say "Pick 1 to 8, or press Enter to go back." ;;
        esac
    done
}

# A new admin account for your team: when you cannot trust the admins the box came with.
do_newadmin() {
    need_root; mac_version
    if [ "$OS" != mac ]; then say "Chrome OS has no local admin accounts to add. Set the developer password instead: menu choice 11."; return 0; fi
    say "== New admin account for your team"
    ask "Name for the account (small letters and digits, like blueops). Enter = cancel:"
    na_u=$ANS
    [ -n "$na_u" ] || return 0
    printf '%s\n' "$na_u" | grep -E -q '^[a-z][a-z0-9_-]{1,30}$' || { say "Use 2 to 31 small letters, digits, - or _, starting with a letter."; return 1; }
    user_exists "$na_u" && { say "$na_u already exists."; return 1; }
    na_i=$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2 >= 501 && $2 < 60000 && $2 > m {m = $2} END {print (m < 501 ? 501 : m + 1)}')
    na_s=/bin/zsh; [ -x /bin/zsh ] || na_s=/bin/bash
    dscl . -create "/Users/$na_u" || { say "Could not create the account."; return 1; }
    dscl . -create "/Users/$na_u" UserShell "$na_s"
    dscl . -create "/Users/$na_u" RealName "$na_u"
    dscl . -create "/Users/$na_u" UniqueID "$na_i"
    dscl . -create "/Users/$na_u" PrimaryGroupID 20
    dscl . -create "/Users/$na_u" NFSHomeDirectory "/Users/$na_u"
    say "  Password for $na_u. You are asked twice. Nothing shows while you type. Write it on your paper card first."
    if ! passwd "$na_u"; then
        say "  No password was set, so the account was removed again."; dscl . -delete "/Users/$na_u" 2>/dev/null; return 1
    fi
    dseditgroup -o edit -a "$na_u" -t user admin 2>/dev/null
    createhomedir -c -u "$na_u" >/dev/null 2>&1 || { mkdir -p "/Users/$na_u"; chown "$na_u:staff" "/Users/$na_u"; chmod 700 "/Users/$na_u"; }
    if user_exists "$na_u" && is_admin "$na_u"; then
        say "  Created: $na_u (UID $na_i), an admin. Test it now in a NEW window: su - $na_u   then   sudo -v"
        autonote "new admin account $na_u (UID $na_i)"
    else say "  Something went wrong: check with dscl . -read /Users/$na_u"; fi
}

# ---------------------------------------------------------------- macOS: kick someone off
do_kick() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_kick; return; fi
    say "== Who is on $HOST right now"
    who 2>/dev/null | ind
    say "  SSH and Screen Sharing sessions (program, account, from):"
    ps -axo pid=,user=,command= 2>/dev/null | grep -E 'sshd(-session)?: |screensharingd|ARDAgent' | grep -v grep | cut -c1-140 | ind
    lsof -nP -iTCP:22 -iTCP:5900 -sTCP:ESTABLISHED 2>/dev/null | awk 'NR > 1 {print "    " $1 " (pid " $2 ", " $3 ") " $9}' | sort -u | sanitize
    pick_user "End the sessions of which account?" || return 0
    dk_u=$PICK
    dk_a=$(who 2>/dev/null | awk -v u="$dk_u" '$1 == u' | grep -E -o '\(([0-9]{1,3}\.){3}[0-9]{1,3}\)' | tr -d '()' | sort -u | first 1)
    user_kick "$dk_u" || return 0
    say "  Kicking is not enough: they log straight back in while the password or key still works."
    yes_ask "  Lock $dk_u as well?" && user_lock "$dk_u"
    if [ -n "$dk_a" ]; then
        if is_protected "$dk_a"; then say "  They came from $dk_a, which is protected: not blocked."
        elif yes_ask "  They came from $dk_a. Block that address?"; then do_block "$dk_a"; fi
    fi
    say "  Next: look for what they left behind (menu 2, Hunt), and check the account's SSH keys: ~$dk_u/.ssh/authorized_keys"
}

# ---------------------------------------------------------------- macOS: services
svc_down() {   # launchd jobs that are not Apple's and ended with an error
    launchctl list 2>/dev/null | awk 'NR > 1 && $1 == "-" && $2 != "0" && $3 !~ /^com\.apple\./ && $3 !~ /^application\./ {print $3 " (last exit code " $2 ")"}'
}
do_services() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_services; return; fi
    while :; do
        say ""
        say "== Services on $HOST"
        ds_d=$(svc_down)
        if [ -n "$ds_d" ]; then say "  DOWN (a job that is not Apple's stopped with an error):"; printf '%s\n' "$ds_d" | ind | sed 's/^/  /'
            say "    why: launchctl print system/<name> | grep -E 'state|last exit|program'   restart: launchctl kickstart -k system/<name>"
        else say "  No third-party job is down."; fi
        say "  Listening:"
        listen_table | awk -F'|' '$2 !~ /^(127\.0\.0\.1|\[::1\]):/ {n = $2; sub(/.*:/, "", n); print "    " $1 " " n "  " $3}' | sort -u | sanitize | first 25
        say ""
        say "  Sharing services (turn off what is not scored):"
        ds_i=0
        printf '%s\n' "$SHARE_LIST" > "$(T ds)"; say "ard|ARD|-|Remote Management (Apple Remote Desktop), port 3283" >> "$(T ds)"; say "print|CUPS|-|Printer sharing" >> "$(T ds)"
        while IFS='|' read -r ds_k ds_l ds_p ds_n; do
            ds_i=$((ds_i + 1))
            case "$ds_k" in
                ard) ds_s=off; ard_on && ds_s=ON ;;
                print) ds_s=off; cupsctl 2>/dev/null | grep -q '^_share_printers=1' && ds_s=ON ;;
                *) [ -f "$ds_p" ] || continue; ds_s=off; [ "$(share_state "$ds_l")" = on ] && ds_s=ON ;;
            esac
            printf '   %2s  %-4s %s\n' "$ds_i" "$ds_s" "$ds_n"
        done < "$(T ds)"
        say "   Enter  Back"
        ask "Type a number to switch that service on or off:"
        [ -n "$ANS" ] || { rm -f "$(T ds)"; return 0; }
        ds_r=$(sed -n "${ANS}p" "$(T ds)" 2>/dev/null)
        [ -n "$ds_r" ] || { say "Pick a number from the list."; continue; }
        ds_k=$(printf '%s' "$ds_r" | cut -d'|' -f1); ds_l=$(printf '%s' "$ds_r" | cut -d'|' -f2); ds_p=$(printf '%s' "$ds_r" | cut -d'|' -f3); ds_n=$(printf '%s' "$ds_r" | cut -d'|' -f4)
        case "$ds_k" in ard|print) ;; *) [ -f "$ds_p" ] || { say "This macOS does not have that service."; continue; } ;; esac
        case "$ds_k" in
            ard) if ard_on; then yes_ask "Turn Remote Management OFF?" && { "$KICK" -deactivate -stop >/dev/null 2>&1; say "  Off."; autonote "service off: Remote Management"; }
                 else yes_ask "Turn Remote Management ON?" && { "$KICK" -activate >/dev/null 2>&1; say "  Asked macOS to turn it on (new macOS only allows this fully from System Settings > Sharing)."; autonote "service on: Remote Management"; }; fi ;;
            print) if cupsctl 2>/dev/null | grep -q '^_share_printers=1'; then yes_ask "Turn printer sharing OFF?" && { cupsctl --no-share-printers; say "  Off."; autonote "service off: printer sharing"; }
                   else yes_ask "Turn printer sharing ON?" && { cupsctl --share-printers; say "  On."; autonote "service on: printer sharing"; }; fi ;;
            *) if [ "$(share_state "$ds_l")" = on ]; then
                   [ "$ds_k" = ssh ] && [ -n "$SSH_CLIENT" ] && say "  WARNING: you are logged in over SSH. Turning it off cuts YOU off too."
                   if yes_ask "Turn OFF: $ds_n? (not if it is scored)"; then
                       [ "$ds_k" = web ] && apachectl stop >/dev/null 2>&1
                       [ "$ds_k" = nfs ] && nfsd disable >/dev/null 2>&1
                       svc_off "$ds_l" "$ds_p"
                       if [ "$(share_state "$ds_l")" = on ]; then say "  It is still on. Try System Settings > General > Sharing."; else say "  Off, and it stays off after a reboot."; autonote "service off: $ds_n"; fi
                   fi
               else
                   if yes_ask "Turn ON: $ds_n?"; then
                       svc_on "$ds_l" "$ds_p"
                       [ "$ds_k" = web ] && apachectl start >/dev/null 2>&1
                       [ "$ds_k" = nfs ] && nfsd enable >/dev/null 2>&1
                       if [ "$(share_state "$ds_l")" = on ]; then say "  On."; autonote "service on: $ds_n"; else say "  It did not start. Try System Settings > General > Sharing, or: launchctl print system/$ds_l"; fi
                   fi
               fi ;;
        esac
    done
}

# ---------------------------------------------------------------- macOS: known bugs and loose settings
vcmp() {   # vcmp A B : is version A older than B? (dotted numbers)
    awk -v a="$1" -v b="$2" 'BEGIN {n = split(a, x, /[.p]/); m = split(b, y, /[.p]/); for (i = 1; i <= (n > m ? n : m); i++) {p = x[i] + 0; q = y[i] + 0; if (p < q) exit 0; if (p > q) exit 1} exit 1}'
}
mac_bugs_short() {
    if [ "$VNUM" -lt 1500 ]; then say "  !! macOS $MACV no longer gets security updates (in late 2026 Apple patches 27, 26 and 15). Known holes stay open: rely on the firewall and on turning services off."; flag
    else say "  macOS $MACV still gets security updates. Pending ones: softwareupdate -l (menu 21)"; fi
    case "$MACV" in 10.13|10.13.0|10.13.1) say "  !! macOS 10.13.0/10.13.1: ANYONE can log in as root with an EMPTY password (CVE-2017-13872). Fix NOW: set a root password with: passwd root"; flag ;; esac
    mb_s=$(sudo -V 2>/dev/null | awk 'NR == 1 {print $3}')
    if [ -n "$mb_s" ] && vcmp "$mb_s" 1.9.5p2; then say "  !! sudo $mb_s is older than 1.9.5p2: any local account can become root (CVE-2021-3156). Update macOS, or watch who can log in."; flag; fi
    return 0
}
do_bugs() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_bugs; return; fi
    say "== Known bugs and loose settings on $HOST ($(mac_name))"
    sec bugs "Old versions"
    mac_bugs_short
    say "  Security data: XProtect $(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || defaults read /System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString 2>/dev/null)   SSH: $(ssh -V 2>&1 | cut -c1-40)"
    sec bugs2 "Loose settings red team looks for first"
    db_f=0
    sip_on || { say "  !! System Integrity Protection is off"; db_f=1; }
    spctl --status 2>/dev/null | grep -q disabled && { say "  !! Gatekeeper is off"; db_f=1; }
    alf_on || say "  application firewall is off (harden step 3; read its warning first)"
    guest_on && { say "  !! guest account is on"; db_f=1; }
    [ -n "$(autologin_user)" ] && { say "  !! automatic login is on, password in /etc/kcpassword"; db_f=1; }
    root_enabled && { say "  !! root has a password (direct root login is possible)"; db_f=1; }
    sshd_view 2>/dev/null | grep -q -i '^permitrootlogin yes' && { say "  !! SSH lets root log in with a password"; db_f=1; }
    [ -f /Library/Preferences/com.apple.VNCSettings.txt ] && { say "  !! a VNC password is stored, only scrambled"; db_f=1; }
    grep -r -l -E 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d 2>/dev/null | sed 's/^/  !! sudo with no password in: /' | grep . && db_f=1
    fdesetup status 2>/dev/null | grep -q 'FileVault is Off' && say "  FileVault is off. Leave it: turning it on in a game means a reboot stops at a password screen."
    # a program that root's launchd job runs, but a normal account can change, is root for that account
    launch_files | grep '^/Library/LaunchDaemons/' | while read -r db_p; do
        plist_prog "$db_p"
        case "$PROG" in /*) [ -e "$PROG" ] || continue
            db_o=$(fown "$PROG")
            case "$db_o" in 0\ ?????-??-?*) ;; *) say "  !! $db_p runs $PROG as root, but that file is \"$(fowner "$PROG")\": whoever can write it becomes root" ;; esac ;;
        esac
    done > "$(T bg)"
    [ -s "$(T bg)" ] && { sanitize < "$(T bg)"; db_f=1; }; rm -f "$(T bg)"
    for db_d in /usr/local/bin /usr/local/sbin /opt/homebrew/bin /Library/LaunchDaemons /Library/LaunchAgents /Applications; do
        [ -d "$db_d" ] || continue
        db_o=$(fowner "$db_d")
        case "$db_o" in *' d???????w?'*) say "  !! $db_d is writable by everyone ($db_o)"; db_f=1 ;; esac
    done
    [ "$db_f" = 1 ] && flag
    say ""
    say "== Root-for-anyone files on the whole disk (set-user-ID; this search takes up to 2 minutes)"
    db_s=$(suid_files deep)
    if [ -n "$db_s" ]; then
        printf '%s\n' "$db_s" | while read -r db_p; do
            db_o=$(fown "$db_p"); db_g=$(sig_of "$db_p")
            if [ "${db_o%% *}" != 0 ]; then say "     $db_p  ($(fowner "$db_p"))"
            elif [ "${db_g#dev:}" != "$db_g" ]; then say "     $db_p  ($(fowner "$db_p"), signed: $db_g)"
            else say "  !! $db_p  ($(fowner "$db_p"), signed: $db_g)"; fi
        done | sanitize
        say "  A line with !! is root-owned and not signed by a known developer: a copy of a shell like this is a root backdoor. Remove the bit: chmod u-s,g-s <file>"
    else say "  none outside Apple's own folders"; fi
    say ""
    say "Fix most of these one step at a time: menu choice 10 (Harden). Each step asks first."
}

# ---------------------------------------------------------------- macOS: domain check
do_domain() {
    need_root; mac_version
    [ "$OS" = mac ] || { say "Chrome OS is not joined to a domain the way a Mac is. Nothing to check here."; return 0; }
    say "== Domain check on $HOST: is the directory (AD or Open Directory) the real problem?"
    [ -n "$LEARN" ] && learn domain
    dd=$(dsconfigad -show 2>/dev/null)
    if [ -z "$dd" ]; then
        say "  This Mac is NOT joined to Active Directory."
        dd_l=$(dscl localhost -list /LDAPv3 2>/dev/null | grep .)
        [ -n "$dd_l" ] && say "  It uses an LDAP / Open Directory server: $dd_l"
        say "  Search order for accounts: $(dscl /Search -read / CSPSearchPath 2>/dev/null | sed 's/^CSPSearchPath: *//' | tr '\n' ' ')"
        return 0
    fi
    printf '%s\n' "$dd" | grep -E -i 'Active Directory (Forest|Domain)|Computer Account|Allowed admin groups|mobile account|Preferred Domain controller|Namespace' | ind
    dd_d=$(printf '%s\n' "$dd" | awk -F'= ' '/Active Directory Domain/ {print $2}')
    dd_g=$(printf '%s\n' "$dd" | awk -F'= ' '/Allowed admin groups/ {print $2}')
    case "$dd_g" in ''|'not set') ;; *) say "  !! Domain groups that are ADMINS of this Mac: $dd_g"; say "     If red team owns the domain, they own this Mac. Remove them (ask your lead): dsconfigad -nogroups"; CUR="Domain admins are local admins"; flag ;; esac
    say "  Domain controllers DNS knows (_ldap._tcp.$dd_d):"
    dd_s=$(tmo 10 dig +short -t SRV "_ldap._tcp.$dd_d" 2>/dev/null | awk '{print $4}' | sed 's/\.$//')
    if [ -n "$dd_s" ]; then
        for dd_h in $dd_s; do
            dd_o=$(tmo 8 sntp "$dd_h" 2>/dev/null | awk '/^[+-][0-9]/ {print $1; exit}')
            dd_r=down; tmo 5 nc -z -G 3 "$dd_h" 389 >/dev/null 2>&1 && dd_r=answers
            say "    $dd_h  LDAP port: $dd_r   clock difference: ${dd_o:-unknown} seconds"
            case "$dd_o" in ''|[+-]0.*|[+-][0-9].*|[+-][0-9][0-9].*|[+-][12][0-9][0-9].*) ;; *) say "    !! more than 5 minutes apart: Kerberos refuses every domain login. Fix the clock: menu 22"; CUR="Clock differs from the domain controller"; flag ;; esac
        done
    else say "    none found: DNS is wrong or the DC is down. This Mac's DNS: $(dns_servers)"; CUR="No domain controller found in DNS"; flag; fi
    say "  Can this Mac still look up a domain account? (id of a domain user should print groups)"
    say "    by hand: id <domain user>   and   dscl '/Active Directory/$(printf '%s' "$dd_d" | cut -d. -f1 | tr 'a-z' 'A-Z')/All Domains' -list /Users | head"
    say "  Kerberos tickets of root: $(klist 2>&1 | first 2 | tr '\n' ' ' | cut -c1-120)"
    say "  Local accounts keep working when the domain is down. Domain accounts do not, unless they are mobile accounts."
}

# ---------------------------------------------------------------- restore from the start-of-game backup
do_restore() {
    need_root; mac_version
    dr_b=$(ls -t "$VAULT"/backup_"${HOST}"_*.tar.gz 2>/dev/null | tail -1)
    [ -n "$dr_b" ] || { say "No backup in the vault. Make one first: menu choice 1."; return 0; }
    say "== Restore from the start-of-game backup: $dr_b"
    dr_p=$1
    [ -n "$dr_p" ] || { ask "Full path of the file or folder to put back (example: /etc/hosts). Enter = cancel:"; dr_p=$ANS; }
    [ -n "$dr_p" ] || return 0
    dr_m=${dr_p#/}
    case "$dr_m" in etc/*) dr_m="private/$dr_m" ;; var/*) dr_m="private/$dr_m" ;; esac
    [ "$OS" = mac ] || dr_m=${dr_p#/}
    dr_n=$(tar -tzf "$dr_b" 2>/dev/null | grep -c -E "^/?$(printf '%s' "$dr_m" | sed 's/[.[\*^$]/\\&/g')(/|\$)")
    [ "${dr_n:-0}" -gt 0 ] || { say "  $dr_p is not in the backup. What is in it: tar -tzf $dr_b | less"; return 0; }
    say "  $dr_n item(s) for $dr_p in the backup."
    yes_ask "  Put it back? The current one is saved in the vault first." || return 0
    if [ -e "$dr_p" ]; then
        dr_s="$VAULT/replaced_${TS}_$(printf '%s' "$dr_p" | tr '/' '_')"
        cp -Rp "$dr_p" "$dr_s" 2>/dev/null && say "  current copy saved: $dr_s"
    fi
    if tar -xzf "$dr_b" -C / "$dr_m" 2>/dev/null || tar -xzf "$dr_b" -C / "/$dr_m" 2>/dev/null; then
        say "  RESTORED: $dr_p ($(fowner "$dr_p"))"
        case "$dr_p" in */dslocal/*) say "  Account files changed: restart the directory service so it reads them: killall opendirectoryd" ;; /etc/pf.conf|/private/etc/pf.conf) say "  Reload it: pfctl -f /etc/pf.conf" ;; /etc/ssh/*|/private/etc/ssh/*) say "  Test it: sshd -t" ;; esac
        autonote "restored $dr_p from $dr_b"
    else say "  The restore failed. By hand: tar -xzf $dr_b -C / $dr_m"; fi
}

# ---------------------------------------------------------------- where is a password written down
do_findpass() {
    need_root; mac_version
    say "== Passwords written down on $HOST (file names and line numbers only; the password itself is never shown)"
    [ -n "$LEARN" ] && learn findpass
    df_n=0
    if [ "$OS" = mac ]; then
        [ -f /etc/kcpassword ] && { say "  !! /etc/kcpassword: the automatic-login password, only scrambled (harden step 2 removes it)"; df_n=1; }
        [ -f /Library/Preferences/com.apple.VNCSettings.txt ] && { say "  !! /Library/Preferences/com.apple.VNCSettings.txt: the VNC password, only scrambled"; df_n=1; }
    fi
    df_l=$(T df)
    { if [ "$OS" = mac ]; then homes | cut -d'|' -f2; else say /home/chronos/user; say /home/chronos; say /root; fi; } > "$df_l"
    while read -r df_h; do
        for df_p in "$df_h/.zsh_history" "$df_h/.bash_history" "$df_h/.sh_history" "$df_h/.mysql_history" "$df_h/.psql_history" "$df_h/.python_history"; do
            [ -f "$df_p" ] || continue
            df_c=$(grep -n -E -i '(-p ?[^ -]|--password[= ]|passw(or)?d[= :]|sshpass|dscl .* -passwd|sysadminctl .*-(newP|p)assword|-adminPassword|mysql .*-p[^ ]|PGPASSWORD=|chpasswd|curl .*-u +[^ ]+:[^ ]+|net user|htpasswd -b|security .*-w )' "$df_p" 2>/dev/null | cut -d: -f1 | first 12 | tr '\n' ' ')
            [ -n "$df_c" ] && { say "  !! $df_p: a password may be typed in a command on line(s) $df_c"; df_n=1; }
        done
        for df_p in "$df_h/.netrc" "$df_h/.my.cnf" "$df_h/.pgpass" "$df_h/.git-credentials" "$df_h/.aws/credentials" "$df_h/.docker/config.json" "$df_h/.config/gh/hosts.yml" "$df_h/.s3cfg"; do
            [ -s "$df_p" ] && { say "  !! $df_p: a file made to hold a login"; df_n=1; }
        done
        tmo 20 find "$df_h/Desktop" "$df_h/Documents" "$df_h/Downloads" "$df_h" -maxdepth 2 -type f \( -iname '*pass*' -o -iname '*cred*' -o -iname '*secret*' -o -iname '*login*' -o -iname '*.kdbx' -o -iname '*.pem' -o -iname '*.ppk' -o -iname 'id_rsa' -o -iname 'id_ed25519' -o -iname '*.ovpn' \) 2>/dev/null | grep -v -E '/Library/|\.app/|/\.Trash/' | sort -u | first 10 | while read -r df_p; do say "  look at: $df_p"; done
    done < "$df_l"
    rm -f "$df_l"
    for df_d in /Library/WebServer /usr/local/var/www /opt/homebrew/var/www /usr/local/etc /opt/homebrew/etc /etc/apache2 /Library/Server; do
        [ -d "$df_d" ] || continue
        tmo 30 grep -r -l -I -E -i "(DB_PASSWORD|db_pass|password[[:space:]]*[=:][[:space:]]*['\"][^'\"]{3,}|requirepass |AuthUserFile|secret_key)" "$df_d" 2>/dev/null | grep -v -E '/share/httpd/|/apache2/original/|/manual/|\.(html|js|map|css|md|txt\.en|sample|default|dist)(\.[a-z.0-9-]*)?$' | first 8 | while read -r df_p; do say "  config file with a password in it: $df_p"; df_n=1; done
    done
    [ "$df_n" = 0 ] && say "  Nothing in the shell histories or the usual login files."
    say ""
    say "  A password you find written down is one red team has too: change it (menu 11), then scrub the history (menu 20)."
}

# ---------------------------------------------------------------- scrub a leaked password out of the history files
do_scrub() {
    need_root; mac_version
    say "== Scrub a leaked password out of the history files"
    say "   Change that password FIRST. Scrubbing only stops the next person reading it."
    read_secret "Type the leaked password (it does not show) and press Enter. Enter alone = cancel:"
    [ -n "$SECRET" ] || return 0
    ds_l=$(T sc); ds_n=0
    { if [ "$OS" = mac ]; then homes | cut -d'|' -f2; else say /home/chronos/user; say /root; fi; } | while read -r ds_h; do
        for ds_p in "$ds_h/.zsh_history" "$ds_h/.bash_history" "$ds_h/.sh_history" "$ds_h/.mysql_history" "$ds_h/.psql_history" "$ds_h/.python_history" "$ds_h"/.zsh_sessions/*; do [ -f "$ds_p" ] && say "$ds_p"; done
    done > "$ds_l"
    while read -r ds_p; do
        ds_c=$(grep -c -F -- "$SECRET" "$ds_p" 2>/dev/null)
        [ "${ds_c:-0}" -gt 0 ] || continue
        ds_n=$((ds_n + 1))
        grep -v -F -- "$SECRET" "$ds_p" > "$ds_p.mac30.$$" 2>/dev/null
        cat "$ds_p.mac30.$$" > "$ds_p"; rm -f "$ds_p.mac30.$$"
        say "  removed $ds_c line(s) from $ds_p"
    done < "$ds_l"
    rm -f "$ds_l"; SECRET=''
    [ "$ds_n" = 0 ] && say "  It is not in any history file."
    say "  A shell that is still open keeps its own copy in memory and writes it back when it closes: close those windows, then run this again."
    autonote "scrubbed a leaked password from $ds_n history file(s)"
}

# ---------------------------------------------------------------- incident facts
# Collects facts for a report. Your team writes the report itself, in its own words.
do_facts() {
    need_root; mac_version
    df_o="$VAULT/facts_${HOST}_$TS.txt"
    {
        say "FACTS for an incident report. Collected $(now_utc) on $HOST by ${SUDO_USER:-root}."
        say "These are facts only. Write the report yourselves, in your own words."
        say ""
        say "Box: $HOST   System: $(if [ "$OS" = mac ]; then mac_name; else cros_name; fi)"
        say "Addresses: $(ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {print $2}' | tr '\n' ' ')$( [ "$OS" = cros ] && ip -4 addr 2>/dev/null | awk '/inet / && $2 !~ /^127/ {print $2}' | tr '\n' ' ')"
        say ""
        say "Addresses you blocked (with the time):"; if [ -s "$VAULT/blocked.txt" ]; then sed 's/^/  /' "$VAULT/blocked.txt"; else say "  none"; fi
        say ""
        say "Evidence saved (file, SHA-256):"
        for df_e in "$VAULT"/evidence/*.info.txt; do [ -f "$df_e" ] && { grep -E '^(Original|SHA-256|Evidence saved|Signed by)' "$df_e" | sed 's/^/  /'; say "  --"; }; done
        say ""
        say "Logins that were accepted (last 24 hours):"
        if [ "$OS" = mac ]; then log_lines 1440 "$SSH_PRED" 'sshd.*Accepted' | grep 'Accepted ' | sed 's/^/  /' | cut -c1-200 | tail -n 25; last 2>/dev/null | grep -v -E '^(reboot|shutdown|wtmp|$)' | first 15 | sed 's/^/  /'
        else last 2>/dev/null | first 15 | sed 's/^/  /'; grep -h 'Accepted ' /var/log/secure /var/log/messages 2>/dev/null | tail -n 20 | cut -c1-200 | sed 's/^/  /'; fi
        say ""
        say "What changed since the start of the game:"
        if [ -f "$BASE" ]; then df_s=$(T fs); take_snapshot "$df_s"; show_diff "$BASE" "$df_s"; rm -f "$df_s"; else say "  (no baseline was made)"; fi
        say ""
        say "Your team's notes:"; if [ -s "$NOTES" ]; then sed 's/^/  /' "$NOTES"; else say "  none"; fi
    } 2>/dev/null | sanitize > "$df_o"
    chmod 600 "$df_o"
    cat "$df_o"
    say ""
    say "Saved: $df_o   (copy it to the person who writes the report)"
}

# ---------------------------------------------------------------- updates
do_update() {
    need_root; mac_version
    if [ "$OS" != mac ]; then say "Chrome OS updates itself and needs a reboot to finish. In developer mode an update can also undo your changes to the system. Ask your lead before: update_engine_client --check_for_update"; return 0; fi
    du_l="$VAULT/update.log"
    say "== Updates on $HOST ($(mac_name))"
    if pgrep -x softwareupdate >/dev/null 2>&1; then say "  An update run is going. The end of its log:"; tail -n 8 "$du_l" 2>/dev/null | ind; return 0; fi
    [ -s "$du_l" ] && { say "  Last run (end of $du_l):"; tail -n 5 "$du_l" | ind; }
    say "  Looking for updates (needs the Internet, can take a minute)..."
    tmo 120 softwareupdate -l 2>&1 | grep -v '^$' | first 30 | ind
    say ""
    say "  RULES: ask your lead first. Most macOS updates need a RESTART, and a restart is downtime for every service."
    say "  This starts the install in the background and does NOT restart. On Apple silicon macOS may ask for an admin password."
    if yes_ask "  Install all listed updates in the background now?"; then
        nohup softwareupdate -i -a > "$du_l" 2>&1 &
        say "  Started. See how it is going: run this choice again, or: tail -f $du_l"
        autonote "started softwareupdate -i -a in the background"
    fi
}

# ---------------------------------------------------------------- clock and time zone
do_clock() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_clock; return; fi
    say "== Clock on $HOST"
    [ -n "$LEARN" ] && learn clock
    say "  Now: $(date)   ($(now_utc))"
    say "  Time zone: $(readlink /etc/localtime 2>/dev/null | sed 's:.*/zoneinfo/::')"
    dc_s=$(systemsetup -getnetworktimeserver 2>/dev/null | sed 's/^.*: *//'); [ -n "$dc_s" ] || dc_s=time.apple.com
    say "  Automatic time: $(systemsetup -getusingnetworktime 2>/dev/null | sed 's/^.*: *//')   server: $dc_s"
    dc_o=$(tmo 12 sntp "$dc_s" 2>/dev/null | awk '/^[+-][0-9]/ {print $1; exit}')
    if [ -n "$dc_o" ]; then say "  Difference from $dc_s: $dc_o seconds"; else say "  $dc_s did not answer (time servers are often blocked in a game network). Use your domain controller or gateway as the server."; fi
    say ""
    say "   1  Sync the clock now from a time server      3  Set the time zone"
    say "   2  Turn automatic time on, with a server      Enter  Back"
    ask "Choice:"
    case "$ANS" in
        1) ask "Time server (Enter = $dc_s; in a domain, type the domain controller's address):"; dc_t=${ANS:-$dc_s}
           if tmo 20 sntp -sS "$dc_t" >/dev/null 2>&1; then say "  Synced from $dc_t. Now: $(date)"; autonote "clock synced from $dc_t"
           elif have ntpdate && tmo 20 ntpdate -u "$dc_t" >/dev/null 2>&1; then say "  Synced from $dc_t. Now: $(date)"; autonote "clock synced from $dc_t"
           else say "  $dc_t did not answer. Set it by hand from a clock you trust: date MMDDhhmmYYYY   (month day hour minute year, example: date 032714302027)"; fi ;;
        2) ask "Time server to use (Enter = $dc_s):"; dc_t=${ANS:-$dc_s}
           systemsetup -setnetworktimeserver "$dc_t" >/dev/null 2>&1; systemsetup -setusingnetworktime on >/dev/null 2>&1
           say "  Automatic time: $(systemsetup -getusingnetworktime 2>/dev/null | sed 's/^.*: *//')   server: $(systemsetup -getnetworktimeserver 2>/dev/null | sed 's/^.*: *//')"
           fda_ok || say "  If nothing changed: Terminal needs Full Disk Access for systemsetup, or use System Settings > General > Date & Time."
           autonote "automatic time on, server $dc_t" ;;
        3) ask "Time zone, like America/Los_Angeles (list them: systemsetup -listtimezones). Enter = cancel:"
           [ -n "$ANS" ] && { if [ -e "/usr/share/zoneinfo/$ANS" ] || [ -e "/var/db/timezone/zoneinfo/$ANS" ]; then systemsetup -settimezone "$ANS" >/dev/null 2>&1; say "  Time zone: $(readlink /etc/localtime 2>/dev/null | sed 's:.*/zoneinfo/::')   Now: $(date)"; autonote "time zone set to $ANS"; else say "  No such time zone: $ANS"; fi; } ;;
    esac
}

# ---------------------------------------------------------------- a fresh copy of this script
# If someone changed this file, destroy it and download a clean one.
do_refresh() {
    need_root
    [ -n "$SCRIPT" ] && [ -f "$SCRIPT" ] || { say "Cannot tell where this script file is. Download it by hand: curl -fsSLO $M30_SRC"; return 1; }
    say "== Fresh copy of this script"
    say "  This file:  $SCRIPT"
    say "  Its fingerprint now: $(hashf "$SCRIPT")"
    say "  Compare it with a teammate's copy: the same version has the same fingerprint. A different one was changed."
    say "  Source: $M30_SRC"
    have curl || { say "  curl is missing. Copy the script from another box (scp) instead."; return 1; }
    yes_ask "  Destroy this file and download a clean copy?" || return 0
    dr_n="$VAULT/mac30.new.$$"
    if ! tmo 60 curl -fsSL "$M30_SRC" -o "$dr_n" 2>/dev/null || [ ! -s "$dr_n" ]; then say "  Download failed (no Internet from this box?). Nothing was changed."; rm -f "$dr_n"; return 1; fi
    if [ "$(head -n 1 "$dr_n")" != '#!/bin/sh' ] || ! grep -q 'mac30.sh' "$dr_n" || ! sh -n "$dr_n" 2>/dev/null; then say "  What came back is not this script. Nothing was changed."; rm -f "$dr_n"; return 1; fi
    dd if=/dev/zero of="$SCRIPT" bs=1 count="$(fsize "$SCRIPT")" conv=notrunc >/dev/null 2>&1
    rm -f "$SCRIPT"
    cat "$dr_n" > "$SCRIPT"; chmod 700 "$SCRIPT"; rm -f "$dr_n"
    say "  Done. New fingerprint: $(hashf "$SCRIPT")"
    say "  Start it again: sudo sh $SCRIPT"
    autonote "fresh copy of mac30.sh downloaded"
    exit 0
}

# ---------------------------------------------------------------- macOS: logs
# Since macOS 10.12 the system log is a database, read with the "log" command.
# A "predicate" is the filter: which program wrote the line, and what it says.
log_show() {   # log_show "title" MINUTES 'predicate' ['grep pattern to keep']
    say ""
    say "== $1 (last $2 minutes)"
    say "   by hand: log show --last ${2}m --style compact --predicate '$3'"
    say "   live:    log stream --style compact --predicate '$3'"
    ls_t=$(T ls)
    tmo 90 log show --last "${2}m" --style compact --predicate "$3" 2>/dev/null | grep -v -E '^(Timestamp|Filtering|Skipping|=====)' | grep . > "$ls_t"
    if [ -n "$4" ]; then grep -E "$4" "$ls_t" > "$ls_t.k"; mv "$ls_t.k" "$ls_t"; fi
    ls_n=$(grep -c . "$ls_t")
    if [ "$ls_n" = 0 ]; then say "   nothing logged"; else say "   $ls_n line(s); the newest 30:"; tail -n 30 "$ls_t" | cut -c1-230 | ind; fi
    rm -f "$ls_t"
}
do_logs() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_logs; return; fi
    while :; do
        say ""
        say "== Logs on $HOST: the important ones, most important first"
        say "   1  SSH logins: accepted and failed                 (who got in over the network)"
        say "   2  sudo: commands run as root                      (needs harden step 5 on new macOS)"
        say "   3  Logins at the screen, unlocks, account changes  (loginwindow, passwords, new accounts)"
        say "   4  Screen Sharing and Remote Management logins"
        say "   5  Software that was installed                     (/var/log/install.log)"
        say "   6  Programs started and stopped by launchd         (new background jobs, crashes)"
        say "   7  Firewall: connections that were blocked"
        say "   8  Web server: top visitors, uploads and errors    (Apache access and error logs)"
        say "   9  Gatekeeper and XProtect: programs macOS refused or removed"
        say "  10  Everything that mentions one word or address   (you type it)"
        say "   Enter  Back"
        ask "Choice (how far back? add minutes after the number, like: 1 180):"
        dl_c=${ANS%% *}; dl_m=${ANS#* }; case "$dl_m" in "$ANS"|''|*[!0-9]*) dl_m=60 ;; esac
        if [ "$VNUM" -lt 1012 ] && [ -n "$dl_c" ]; then
            say "   This macOS is older than 10.12: the log is the file /var/log/system.log. The newest lines that match:"
            case "$dl_c" in 1) grep -E 'sshd' /var/log/system.log | tail -n 30 | ind ;; 2) grep -E 'sudo' /var/log/system.log | tail -n 30 | ind ;; 5) tail -n 40 /var/log/install.log | ind ;; *) tail -n 40 /var/log/system.log | ind ;; esac
            continue
        fi
        case "$dl_c" in
            1) log_show "SSH logins" "$dl_m" "$SSH_PRED"
               say "   Logins macOS recorded (last):"; last 2>/dev/null | grep -v -E '^(reboot|shutdown|wtmp|$)' | first 10 | ind ;;
            2) log_show "sudo" "$dl_m" 'process == "sudo" AND (eventMessage CONTAINS "COMMAND=" OR eventMessage CONTAINS "incorrect password" OR eventMessage CONTAINS "NOT in sudoers")'
               sudo -V 2>/dev/null | grep -q 'Log when a command is allowed' || say "   NOTE: this macOS does not log allowed sudo commands until you turn it on: menu 10 (Harden), step 5." ;;
            3) log_show "Screen logins and account changes" "$dl_m" '(process == "loginwindow" AND (eventMessage CONTAINS "login" OR eventMessage CONTAINS "Login" OR eventMessage CONTAINS "USER_PROCESS")) OR (process == "opendirectoryd" AND (eventMessage CONTAINS[c] "password" OR eventMessage CONTAINS[c] "created" OR eventMessage CONTAINS[c] "deleted")) OR (process == "sysadminctl") OR (process == "passwd") OR (process == "authd" AND eventMessage CONTAINS "Failed")' ;;
            4) log_show "Screen Sharing and Remote Management" "$dl_m" 'process == "screensharingd" OR process == "ARDAgent"' 'Authentication|[Cc]onnect|[Ss]ession' ;;
            5) say ""; say "== Software installed (from /var/log/install.log; the newest 30)"
               say "   by hand: grep -E 'Installed|PackageKit: Extracting|Install' /var/log/install.log | tail"
               grep -h -E 'Installed "|PackageKit: (Extracting|Installed)|installer\[.*Package|Running install actions|softwareupdate.*(Starting|Downloading|Installing)' /var/log/install.log 2>/dev/null | tail -n 30 | cut -c1-220 | ind
               say "   Packages macOS has a receipt for, newest first: ls -lt /var/db/receipts | head" ;;
            6) if [ -f /var/log/com.apple.xpc.launchd/launchd.log ]; then
                   say ""; say "== launchd: jobs that are not Apple's (from /var/log/com.apple.xpc.launchd/launchd.log; the newest 30)"
                   say "   by hand: grep -v 'com.apple' /var/log/com.apple.xpc.launchd/launchd.log | tail"
                   grep -v -E 'com\.apple\.|application\.com\.apple' /var/log/com.apple.xpc.launchd/launchd.log 2>/dev/null | grep -E 'spawn|exited|bootstrap|removing|internal event: (INIT|WILL_SPAWN|SOURCE_ATTACH)' | tail -n 30 | cut -c1-230 | ind
               else log_show "launchd" "$dl_m" 'process == "launchd" AND (eventMessage CONTAINS "exited" OR eventMessage CONTAINS "spawn" OR eventMessage CONTAINS "Service")' ; fi ;;
            7) log_show "Firewall" "$dl_m" 'process == "socketfilterfw" OR (process == "kernel" AND eventMessage CONTAINS "pf:")' 'Deny|Stealth|Block|block|pf:'
               [ -f /var/log/appfirewall.log ] && { say "   /var/log/appfirewall.log (older macOS):"; tail -n 15 /var/log/appfirewall.log | ind; } ;;
            8) say ""; say "== Web server logs"
               for dl_f in /var/log/apache2/access_log /usr/local/var/log/httpd/access_log /opt/homebrew/var/log/httpd/access_log /usr/local/var/log/nginx/access.log /opt/homebrew/var/log/nginx/access.log; do
                   [ -s "$dl_f" ] || continue
                   say "   $dl_f"
                   say "   Top visitors:"; awk '{print $1}' "$dl_f" | sort | uniq -c | sort -rn | first 6 | sed 's/^/     /'
                   say "   Uploads and odd requests (POST, PUT, shells, ../):"; grep -E '"(POST|PUT) |\.\./|cmd=|/etc/passwd|\.php\?|wget|curl|base64' "$dl_f" | tail -n 12 | cut -c1-220 | ind | sed 's/^/   /'
               done
               for dl_f in /var/log/apache2/error_log /usr/local/var/log/nginx/error.log /opt/homebrew/var/log/nginx/error.log; do [ -s "$dl_f" ] && { say "   $dl_f (newest 8):"; tail -n 8 "$dl_f" | cut -c1-220 | ind | sed 's/^/   /'; }; done
               say "   by hand: tail -f /var/log/apache2/access_log" ;;
            9) log_show "Gatekeeper and XProtect" "$dl_m" '(process == "syspolicyd" AND (eventMessage CONTAINS[c] "denied" OR eventMessage CONTAINS[c] "blocked" OR eventMessage CONTAINS[c] "malware")) OR process == "XProtectRemediator" OR (process == "XProtect" AND eventMessage CONTAINS[c] "detect")' ;;
            10) ask "The word or address to look for (letters, digits, dots, dashes):"
                dl_w=$(printf '%s' "$ANS" | tr -cd 'A-Za-z0-9._:@/-')
                [ -n "$dl_w" ] && log_show "Lines that mention $dl_w" "$dl_m" "eventMessage CONTAINS[c] \"$dl_w\"" ;;
            '') return 0 ;;
            *) say "Pick 1 to 10, or press Enter to go back." ;;
        esac
        say ""; say "Press Enter for the list of logs."; read -r _ || return 0
    done
}

# ---------------------------------------------------------------- macOS: cheat sheet
do_cheat() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_cheat; return; fi
    while :; do
        say ""
        say "== Cheat sheet for $HOST ($(mac_name)): pick a topic"
        say "   1  Accounts and passwords        6  Firewall (two of them)"
        say "   2  Admins and sudo               7  Logs"
        say "   3  What starts by itself          8  Files: find, check, lock"
        say "   4  Processes                      9  Network settings"
        say "   5  Ports and connections         10  Sharing services on/off"
        say "  11  Where things are on a Mac (if you know Linux)"
        say "   Enter  Back"
        ask "Topic:"
        case "$ANS" in
            1) cat <<'CH'
  -- Accounts and passwords (a Mac keeps accounts in a directory, not in /etc/passwd)
  dscl . -list /Users UniqueID | awk '$2 >= 500'      people (UID 500 and up); under 500 = system accounts
  dscl . -list /Users UniqueID | awk '$2 == 0'        root-level accounts: only root should show
  dscl . -read /Users/<name>                          everything about one account
  dscl . -list /Users IsHidden                        accounts hidden from the login window
  id <name>        groups of an account               who ; w ; last | head     who is / was logged in
  passwd <name>                                       new password (asks twice; never put it in the command)
  pwpolicy -u <name> -disableuser    /  -enableuser   lock / unlock an account
  sysadminctl -deleteUser <name> -keepHome            delete an account, keep its files
  defaults read /Library/Preferences/com.apple.loginwindow    guest account, automatic login
CH
               ;;
            2) cat <<'CH'
  -- Admins and sudo (on a Mac, the admin group is the sudo group)
  dscl . -read /Groups/admin GroupMembership          who is an admin
  dseditgroup -o edit -d <name> -t user admin         take admin away     (-a instead of -d gives it)
  dsmemberutil checkmembership -U <name> -G admin     is this account an admin (also through other groups)
  cat /etc/sudoers ; ls -la /etc/sudoers.d            sudo rules; NOPASSWD = sudo with no password
  visudo    /    visudo -f /etc/sudoers.d/<file>      the only safe way to edit them (checks before saving)
  sudo -l -U <name>                                   what one account may run with sudo
  dscl . -read /Users/root AuthenticationAuthority    prints a line = root has a password (normally it has none)
CH
               ;;
            3) cat <<'CH'
  -- What starts by itself (launchd is the Mac's systemd; a job is one .plist file)
  ls -la /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents     third-party jobs (red team's too)
  /System/Library/LaunchDaemons and LaunchAgents      Apple's own; protected by SIP
  plutil -p <file.plist>                              read a job file: Program / ProgramArguments is what it runs
  launchctl list | grep -v com.apple                  loaded jobs that are not Apple's (PID, last exit code, name)
  launchctl print system/<name>                       one job in full: program, state, last exit
  launchctl bootout system /Library/LaunchDaemons/<file>      stop a job       (bootstrap instead of bootout starts it)
  launchctl bootout gui/<uid> ~/Library/LaunchAgents/<file>   stop a user's agent (uid: id -u <name>)
  launchctl disable system/<name>                     keep it from starting at boot
  sfltool dumpbtm                                     login and background items (macOS 13 and later)
  crontab -l -u <name> ; ls /usr/lib/cron/tabs ; atq  cron and at jobs
  defaults read /Library/Preferences/com.apple.loginwindow LoginHook      a script run at every login
CH
               ;;
            4) cat <<'CH'
  -- Processes
  ps -axo pid,ppid,user,lstart,command | less         every process with its start time and full command
  ps -p <pid> -o pid,ppid,user,lstart,command         one process; ppid = who started it
  lsof -p <pid> | head -30                            its files; the first "txt" line is the program file
  lsof -nP -a -p <pid> -i                             its network connections
  codesign -dv --verbose=2 <program>                  who signed it. "not signed" or "adhoc" = not Apple, not a known developer
  spctl -a -vv <app>                                  would Gatekeeper let it run?
  kill -STOP <pid>  (freeze, to look at it)           kill -9 <pid>  (end it)      pkill -KILL -u <name>  (all of one account)
CH
               ;;
            5) cat <<'CH'
  -- Ports and connections (there is no ss on a Mac)
  lsof -nP -iTCP -sTCP:LISTEN                         listening TCP ports with the program and account
  lsof -nP -iUDP                                      UDP ports
  lsof -nP -iTCP -sTCP:ESTABLISHED                    open connections: program, this box -> other box
  lsof -nP -iTCP:<port>                               who has this port
  lsof -nP -i @<address>                              everything talking to one address
  netstat -an -p tcp | grep LISTEN                    the same without program names
  nettop -P -L 1                                      traffic per program, one snapshot
  "launchd" listening on 22, 445 or 5900 is normal: launchd starts the service when someone connects.
CH
               ;;
            6) cat <<'CH'
  -- Firewall: a Mac has two
  A) The application firewall decides which PROGRAMS may accept connections.
     /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate | --setglobalstate on | --listapps
     /usr/libexec/ApplicationFirewall/socketfilterfw --add <program> ; ... --unblockapp <program>     allow a server program
     Stealth mode (--setstealthmode on) stops answers to ping: not on a box that is scored with ping.
  B) pf, the packet filter, blocks ADDRESSES and ports (same pf as on BSD).
     pfctl -s info | head -1          is pf on?            pfctl -sr                 the rules
     pfctl -a mac30 -t mac30_blocked -T show               addresses this script blocked
     pfctl -f /etc/pf.conf ; pfctl -E                      load the rules and turn pf on        pfctl -d   turn pf off
     pfctl -k <address>                                    cut that address's open connections
     Rules live in /etc/pf.conf and /etc/pf.anchors. Test a file before loading it: pfctl -n -f /etc/pf.conf
CH
               ;;
            7) cat <<'CH'
  -- Logs (macOS 10.12 and later: a database read with the log command, not text files)
  log show --last 30m --style compact --predicate 'process BEGINSWITH "sshd"'       SSH, last 30 minutes
  log show --last 1h --style compact --predicate 'process == "sudo"'                sudo
  log show --last 1h --style compact --predicate 'eventMessage CONTAINS "<text>"'   anything that mentions a text
  log stream --style compact --predicate 'process BEGINSWITH "sshd"'                watch live (Ctrl+C stops)
  last | head                                         logins, with the address they came from
  /var/log/install.log                                software installs        /var/log/system.log    old-style log
  /var/log/apache2/access_log and error_log           the built-in web server
  /var/log/com.apple.xpc.launchd/launchd.log          every job launchd started or stopped
  log erase needs root and wipes the log database: if the log starts today, someone ran it.
CH
               ;;
            8) cat <<'CH'
  -- Files
  find /etc /Library/LaunchDaemons /Library/LaunchAgents -type f -cmin -30      changed in the last 30 minutes
  ls -la@O <file>                                     owner, mode, extended attributes (@) and flags (O)
  chflags nouchg <file>                               unlock a file red team locked ("uchg" in ls -lO)
  xattr -l <file>                                     com.apple.quarantine = it was downloaded (and from where)
  mdls -name kMDItemWhereFroms <file>                 the web address a downloaded file came from
  shasum -a 256 <file>                                fingerprint         file <file>    what kind of file it is
  /tmp is /private/tmp, /etc is /private/etc, /var is /private/var (the same folders).
  System files cannot be changed while SIP is on: csrutil status
CH
               ;;
            9) cat <<'CH'
  -- Network settings
  ifconfig | grep 'inet '                             addresses        route -n get default | grep gateway     gateway
  networksetup -listallnetworkservices                the connections ("Ethernet", "Wi-Fi")
  networksetup -getdnsservers Ethernet                DNS for one connection      -setdnsservers Ethernet <address>
  scutil --dns | grep nameserver                      the DNS servers really in use
  scutil --proxy                                      proxies; red team sets one to read web traffic
  networksetup -setwebproxystate Ethernet off ; networksetup -setsecurewebproxystate Ethernet off ; networksetup -setautoproxystate Ethernet off
  cat /etc/hosts ; ls /etc/resolver                   names that are answered locally instead of by DNS
  dscacheutil -flushcache ; killall -HUP mDNSResponder        forget cached DNS answers
  scutil --get ComputerName ; hostname                the box's names
CH
               ;;
            10) cat <<'CH'
  -- Sharing services (System Settings > General > Sharing)
  launchctl print-disabled system | grep -v com.apple.[A-Z]      services switched on/off for boot
  Remote Login (SSH):   launchctl bootout system/com.openssh.sshd ; launchctl disable system/com.openssh.sshd      (off)
                        launchctl enable system/com.openssh.sshd ; launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist   (on)
  Screen Sharing:       the same with com.apple.screensharing and /System/Library/LaunchDaemons/com.apple.screensharing.plist
  File Sharing (SMB):   the same with com.apple.smbd ;  shared folders: sharing -l ;  guests: sysadminctl -smbGuestAccess off
  Remote Management:    /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -deactivate -stop
  Web server (Apache):  apachectl stop | start | configtest ;  config: /etc/apache2/httpd.conf ;  pages: /Library/WebServer/Documents
  Printer sharing:      cupsctl --no-share-printers
  Homebrew services (as the user who installed them): brew services list ;  their jobs are homebrew.mxcl.* in LaunchDaemons / LaunchAgents
CH
               ;;
            11) cat <<'CH'
  -- If you know Linux: where the same thing is on a Mac
  /etc/passwd, useradd, usermod       ->  dscl . , sysadminctl , dseditgroup        (/etc/passwd is not used for logins)
  /etc/shadow                         ->  /var/db/dslocal/nodes/Default/users/<name>.plist
  the sudo or wheel group             ->  the admin group
  systemctl, /etc/systemd             ->  launchctl, /Library/LaunchDaemons and LaunchAgents (.plist files)
  journalctl, /var/log/auth.log       ->  log show --predicate ...
  ss -tulnp                           ->  lsof -nP -iTCP -sTCP:LISTEN
  iptables, nft                       ->  pfctl (addresses and ports) and socketfilterfw (programs)
  apt, dnf                            ->  softwareupdate (Apple's updates); brew if Homebrew is installed
  /home                               ->  /Users            root's home: /var/root
  /root/.ssh/authorized_keys          ->  /var/root/.ssh/authorized_keys
  chattr +i, lsattr                   ->  chflags uchg, ls -lO
  timeout, sha256sum, ip, free        ->  not there: use shasum -a 256, ifconfig, vm_stat
  sed -i 's/a/b/' file                ->  sed -i '' 's/a/b/' file      (the Mac's sed needs the empty '')
CH
               ;;
            '') return 0 ;;
            *) say "Pick 1 to 11, or press Enter to go back." ;;
        esac
        say ""; say "Press Enter for the topics."; read -r _ || return 0
    done
}

# ---------------------------------------------------------------- SOS
# Something is wrong right now. The fastest checks only, then what to do.
do_sos() {
    need_root; mac_version
    if [ "$OS" != mac ]; then cros_sos; return; fi
    say "== SOS on $HOST   $(date '+%H:%M:%S')   Breathe. Read top to bottom."
    say ""
    say "1. Who is on the box right now:"
    who 2>/dev/null | ind
    ps -axo pid=,user=,command= 2>/dev/null | grep -E 'sshd(-session)?: [a-zA-Z_]' | grep -v grep | cut -c1-100 | ind
    say ""
    say "2. Services that are down, and what listens:"
    so_d=$(svc_down); [ -n "$so_d" ] && printf '%s\n' "$so_d" | sed 's/^/  DOWN: /'
    listen_table | awk -F'|' '$2 !~ /^(127\.0\.0\.1|\[::1\]):/ {n = $2; sub(/.*:/, "", n); printf "%s/%s(%s) ", $1, n, $3}' | fold -s -w 100 | ind
    chk_talk; chk_procs
    say ""
    say "== Files changed in the last 15 minutes:"
    so_c=$(changed_files 15); if [ -n "$so_c" ]; then printf '%s\n' "$so_c" | ind; else say "  none in the folders that matter"; fi
    say ""
    say "== What to do, in this order"
    say "  a) A scored service is DOWN: fix that first. launchctl print system/<name> ; the log (menu 25). Restore a broken config: menu 17."
    say "  b) Someone is logged in who should not be: menu 13 (kick, lock, block). Never block a protected address."
    say "  c) A program marked !! above: save it (menu 5), THEN kill -9 <pid>, then hunt for how it starts (menu 2)."
    say "  d) Tell your lead what you saw and what you did. Write it down: menu 6."
    summary
}

# ================================================================ Chrome OS
# Chrome OS only gives a shell in developer mode (crosh > shell, or Ctrl+Alt+F2).
# The system disk is read-only and signed. What a person adds goes to /usr/local,
# /home and /mnt/stateful_partition. A TEST image is different: it ships with a
# public root password and public SSH keys, on purpose, for developers.
lsbv() { grep "^$1=" /etc/lsb-release 2>/dev/null | first 1 | cut -d= -f2-; }
cros_name() { say "Chrome OS $(lsbv CHROMEOS_RELEASE_VERSION), board $(lsbv CHROMEOS_RELEASE_BOARD), $(lsbv CHROMEOS_RELEASE_TRACK), $(uname -m)"; }
cros_dev() { [ "$(crossystem cros_debug 2>/dev/null)" = 1 ]; }
cros_test() { { lsbv CHROMEOS_RELEASE_TRACK; lsbv CHROMEOS_RELEASE_DESCRIPTION; lsbv CHROMEOS_RELEASE_BUILD_TYPE; } | grep -q -i test; }
cros_rootrw() { awk '$2 == "/" {o = $4} END {exit !(o ~ /(^|,)rw(,|$)/)}' /proc/mounts 2>/dev/null; }
cros_verity() { grep -q -E 'dm_verity|dm-verity| dm=' /proc/cmdline 2>/dev/null; }
DEVPW=/mnt/stateful_partition/etc/devmode.passwd
TESTPW=test0000
# Does a password hash match the public test password?
hash_is_test() {
    case "$1" in
        '$1$'*) ht_s=$(printf '%s' "$1" | cut -d'$' -f3); [ "$(openssl passwd -1 -salt "$ht_s" "$TESTPW" 2>/dev/null)" = "$1" ] ;;
        '$5$'*) ht_s=$(printf '%s' "$1" | cut -d'$' -f3); [ "$(openssl passwd -5 -salt "$ht_s" "$TESTPW" 2>/dev/null)" = "$1" ] ;;
        '$6$'*) ht_s=$(printf '%s' "$1" | cut -d'$' -f3); [ "$(openssl passwd -6 -salt "$ht_s" "$TESTPW" 2>/dev/null)" = "$1" ] ;;
        *) return 1 ;;
    esac
}
shadow_of() { awk -F: -v u="$1" '$1 == u {print $2}' /etc/shadow 2>/dev/null; }
cros_listen() {   # proto|address:port|program|pid
    if have ss; then ss -H -tulnp 2>/dev/null | awk '{p = ""; q = ""; if (match($0, /\(\("[^"]+"/)) p = substr($0, RSTART + 3, RLENGTH - 4); if (match($0, /pid=[0-9]+/)) q = substr($0, RSTART + 4, RLENGTH - 4); print $1 "|" $5 "|" (p == "" ? "?" : p) "|" q}' | sort -u
    else netstat -tulnp 2>/dev/null | awk 'NR > 2 {n = split($NF, a, "/"); print $1 "|" $4 "|" (n > 1 ? a[2] : "?") "|" a[1]}' | sort -u; fi
}
cros_conn_lines() {   # one line per open connection, with the program
    if have ss; then ss -H -tnp state established 2>/dev/null | awk '{p = "?"; q = ""; if (match($0, /\(\("[^"]+"/)) p = substr($0, RSTART + 3, RLENGTH - 4); if (match($0, /pid=[0-9]+/)) q = substr($0, RSTART, RLENGTH); print p " " q ", " $3 " -> " $4}' | sort -u
    else netstat -tnp 2>/dev/null | awk '/ESTABLISHED/ {print $NF " " $4 " -> " $5}' | sort -u; fi
}
cros_keyfiles() {
    for ck in /root/.ssh/authorized_keys /home/chronos/user/.ssh/authorized_keys /home/chronos/.ssh/authorized_keys /usr/share/chromeos-ssh-config/keys/authorized_keys /usr/local/etc/ssh/authorized_keys /mnt/stateful_partition/etc/ssh/authorized_keys; do [ -f "$ck" ] && say "$ck"; done
    cx=$(ps -eo args 2>/dev/null | grep '[s]shd' | grep -o 'AuthorizedKeysFile=[^ ]*' | cut -d= -f2 | first 1)
    [ -n "$cx" ] && [ -f "$cx" ] && say "$cx"
}
cros_jobs_running() { initctl list 2>/dev/null | awk '/start\/running/ {print $1}' | sort -u; }
cros_shellfiles() { for cs in /root/.bashrc /root/.profile /root/.bash_profile /home/chronos/user/.bashrc /home/chronos/user/.profile /home/chronos/user/.bash_profile /home/chronos/.bashrc /etc/profile /etc/bash/bashrc /etc/profile.d/* /usr/local/etc/profile.d/*; do [ -f "$cs" ] && say "$cs"; done; }

cros_snapshot() {
    awk -F: '$3 == 0 || $7 !~ /(nologin|false)$/ {print "ACCOUNT=" $1 " uid=" $3 " shell=" $7 " home=" $6}' /etc/passwd 2>/dev/null
    for cn_f in /etc/sudoers /etc/sudoers.d/*; do [ -f "$cn_f" ] && grep -v -E '^[[:space:]]*(#|$)' "$cn_f" 2>/dev/null | sed "s|^|SUDO=$cn_f: |"; done
    cros_keyfiles | sort -u | while read -r cn_f; do say "KEYS=$cn_f keys=$(grep -c -v -E '^[[:space:]]*(#|$)' "$cn_f") $(short "$cn_f")"; done
    cros_listen | awk -F'|' '{print "LISTEN=" $1 " " $2 " " $3}'
    for cn_f in /etc/init/*.conf /etc/init/*.override; do [ -f "$cn_f" ] && say "JOBFILE=$cn_f $(short "$cn_f")"; done
    # /usr/local is the part of the disk a person can write, even with a checked system disk: every program there, with its fingerprint
    for cn_f in /usr/local/bin/* /usr/local/sbin/* /usr/local/etc/* /usr/local/etc/init/*; do
        if [ -f "$cn_f" ] && [ ! -L "$cn_f" ]; then say "LOCAL=$cn_f $(fsize "$cn_f") $(mtime "$cn_f")"; elif [ -e "$cn_f" ]; then say "LOCAL=$cn_f"; fi
    done
    for cn_f in "$DEVPW" /mnt/stateful_partition/etc/ssh/sshd_config /usr/local/etc/ssh/sshd_config /etc/ssh/sshd_config; do [ -f "$cn_f" ] && say "SYSFILE=$cn_f $(short "$cn_f")"; done
    cros_shellfiles | while read -r cn_f; do say "SHELLFILE=$cn_f $(short "$cn_f")"; done
    for cn_f in /etc/opt/chrome/policies/managed/*.json /etc/opt/chrome/policies/recommended/*.json /etc/chrome_dev.conf; do [ -f "$cn_f" ] && say "POLICY=$cn_f $(short "$cn_f")"; done
    iptables -S 2>/dev/null | grep -E '^-P|ACCEPT|DNAT|REDIRECT' | sed 's/^/FIREWALL=/'
    grep -v -E '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -v -E '^(127\.0\.0\.1|::1)[[:space:]]+localhost' | sed 's/^/HOSTS=/'
    say "DNS=$(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
    say "SETTING=developer mode: $(crossystem cros_debug 2>/dev/null)"
    say "SETTING=root password: $(if hash_is_test "$(shadow_of root)"; then say 'the PUBLIC test password'; else say 'not the test password'; fi)"
    say "SETTING=developer password: $(if [ -s "$DEVPW" ]; then say set; else say 'not set'; fi)"
    for cn_f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f "$cn_f" ] && grep -v -E '^[[:space:]]*(#|$)' "$cn_f" 2>/dev/null | sed "s|^|CRON=$cn_f: |"; done
}
TAGMAP="$TAGMAP|JOB=service job (upstart)|JOBFILE=service job file|LOCAL=file in /usr/local|POLICY=Chrome policy file|FIREWALL=firewall rule"

crs_mode() {
    sec crmode "Developer mode and image type: how open is this device"
    cm_f=0
    if cros_dev; then say "  Developer mode is ON: a root shell is possible (for you, and for red team)."; else say "  Developer mode is off."; fi
    if cros_test; then say "  !! This is a TEST image ($(lsbv CHROMEOS_RELEASE_TRACK)). Test images ship with a public root password and public SSH keys."; cm_f=1; fi
    if cros_verity; then say "  System disk checking (rootfs verification) is on: the system files cannot be changed."
    else say "  System disk checking is OFF: the system files can be changed $(cros_rootrw && say '(and the disk is mounted writable right now)')."; fi
    [ "$(crossystem dev_boot_usb 2>/dev/null)" = 1 ] && say "  Booting from USB is allowed (crossystem dev_boot_usb=1). Turn off: crossystem dev_boot_usb=0"
    [ "$cm_f" = 1 ] && { flag; nxt "change the passwords and deal with the SSH keys now: menu choice 10 (Harden)."; }
    return 0
}
crs_pass() {
    sec crpass "Passwords: the public test password, and the developer password"
    cp_f=0
    for cp_u in root chronos; do
        cp_h=$(shadow_of "$cp_u")
        if hash_is_test "$cp_h"; then say "  !! $cp_u still has the public test password ($TESTPW). Everyone knows it."; cp_f=1
        else case "$cp_h" in ''|'*'|'!'*|x) say "  $cp_u: no password login" ;; *) say "  $cp_u: has its own password" ;; esac; fi
    done
    if [ -s "$DEVPW" ]; then
        if hash_is_test "$(cut -d: -f2 "$DEVPW" | first 1)"; then say "  !! the developer password is the public test password"; cp_f=1; else say "  The developer password is set (it guards sudo and the Ctrl+Alt+F2 login)."; fi
    else say "  !! no developer password: in developer mode, sudo as chronos asks for NO password"; cp_f=1; fi
    if [ "$cp_f" = 1 ]; then
        hash_is_test "$(shadow_of root)" && pgrep -x sshd >/dev/null 2>&1 && say "  The developer password does NOT replace the test password for SSH: while sshd runs, the test password still gets in. Stop sshd or limit port 22 (menu choice 10)."
        flag; nxt "menu choice 10 walks through all of it. By hand: chromeos-setdevpasswd   and   passwd root (root needs a writable system disk)"
    fi
    return 0
}
crs_accounts() {
    sec craccounts "Accounts: root-level ones, and accounts that can log in"
    ca_f=0
    awk -F: '$3 == 0 && $1 != "root" {print "  !! " $1 " has UID 0: it IS root, under another name"}' /etc/passwd | grep . && ca_f=1
    awk -F: '$7 !~ /(nologin|false)$/ && $1 != "root" && $1 != "chronos" {print "  can log in: " $1 " (UID " $3 ", " $7 ")"}' /etc/passwd
    awk -F: '$2 != "x" && $2 != "*" && $2 != "!" && $2 != "" {print "  !! " $1 " has its password hash inside /etc/passwd"}' /etc/passwd | grep . && ca_f=1
    for ca_s in /etc/sudoers /etc/sudoers.d/*; do [ -f "$ca_s" ] && grep -H -n -E 'NOPASSWD|!authenticate' "$ca_s" 2>/dev/null | grep -v -E ':[0-9]+:[[:space:]]*#' | sanitize | sed 's/^/  sudo with no password: /'; done
    if [ "$ca_f" = 1 ]; then flag; nxt "an extra UID 0 account is a backdoor. Remove its line from /etc/passwd (the system disk must be writable: mount -o remount,rw /)"
    else ok "only root has UID 0, and no password hash sits in /etc/passwd"; fi
    return 0
}
crs_ssh() {
    sec crssh "SSH: is it on, and which keys get in without a password"
    cs_f=0
    if pgrep -x sshd >/dev/null 2>&1; then say "  sshd is RUNNING: $(ps -eo args 2>/dev/null | grep '[s]shd' | first 1 | cut -c1-140)"
    else say "  sshd is not running."; fi
    cros_keyfiles | sort -u > "$(T ck)"
    while read -r cs_k; do
        cs_n=$(grep -c -v -E '^[[:space:]]*(#|$)' "$cs_k")
        say "  $cs_k: $cs_n key(s)"
        grep -v -E '^[[:space:]]*(#|$)' "$cs_k" | awk '{print "      " (NF >= 3 ? $NF : "(no name)") "  ..." substr($2, length($2) - 15)}' | sanitize
        case "$cs_k" in /usr/share/chromeos-ssh-config/*) say "  !! these are the public test keys that every Chromium OS developer has"; cs_f=1 ;; esac
        if grep -q -E 'AAAAB3NzaC1yc2EAAAABIwAAAQEAvsNpFdK5lb0GfKx|ChromeOS test key|testing_rsa' "$cs_k" 2>/dev/null; then say "  !! $cs_k holds a public Chromium OS test key"; cs_f=1; fi
    done < "$(T ck)"
    [ -s "$(T ck)" ] || ok "no authorized_keys file found"
    rm -f "$(T ck)"
    if pgrep -x sshd >/dev/null 2>&1 && hash_is_test "$(shadow_of root)"; then say "  !! sshd is running AND root has the public test password"; cs_f=1; fi
    [ "$cs_f" = 1 ] && { flag; nxt "if SSH is not scored: stop openssh-server. If it is: change the passwords and remove the test keys (menu choice 10)."; }
    return 0
}
crs_listen() {
    sec crlisten "Listening ports: what can be reached from the network"
    cros_listen > "$(T cl)"; cl_f=0
    while IFS='|' read -r cl_p cl_a cl_c cl_i; do
        cl_x=''
        case "$cl_a" in 127.*|'[::1]'*|localhost*) cl_x=' (this device only)' ;; *)
            if [ -f "$BASE" ] && ! grep -q -x -F "LISTEN=$cl_p $cl_a $cl_c" "$BASE"; then cl_x='  <- NEW since the baseline'; cl_f=1; fi ;;
        esac
        if [ -n "$cl_i" ]; then cl_e=$(readlink "/proc/$cl_i/exe" 2>/dev/null); odd_path "$cl_e" && { cl_x="$cl_x  <- program runs from $cl_e"; cl_f=1; }; case "$cl_e" in /usr/local/*) cl_x="$cl_x  <- program is in /usr/local (added by a person)" ;; esac; fi
        say "  $cl_p $cl_a  $cl_c$cl_x" | sanitize
    done < "$(T cl)"
    [ -s "$(T cl)" ] || say "  nothing is listening"
    rm -f "$(T cl)"
    say "  Ports the firewall lets in: $(iptables -S INPUT 2>/dev/null | grep ACCEPT | grep -o -E 'dports? [0-9:,]+' | awk '{print $2}' | sort -u | tr '\n' ' ')   (INPUT default: $(iptables -S INPUT 2>/dev/null | awk '/^-P/ {print $3}'))"
    [ "$cl_f" = 1 ] && { flag; nxt "find the program: ss -tulnp | grep <port> ; ls -l /proc/<pid>/exe"; }
    return 0
}
crs_procs() {
    sec crprocs "Running programs: from /usr/local, temporary folders, or deleted from disk"
    cq_f=0
    for cq_d in /proc/[0-9]*; do
        cq_e=$(readlink "$cq_d/exe" 2>/dev/null); [ -n "$cq_e" ] || continue
        cq_i=${cq_d#/proc/}
        case "$cq_e" in
            *' (deleted)') say "  !! pid $cq_i runs a program that was deleted from disk: $cq_e   ($(tr '\000' ' ' < "$cq_d/cmdline" 2>/dev/null | cut -c1-80))"; cq_f=1 ;;
            /tmp/*|/dev/shm/*|/var/tmp/*|/run/*|/home/*|/mnt/stateful_partition/*|/media/*) say "  !! pid $cq_i runs from $cq_e   ($(tr '\000' ' ' < "$cq_d/cmdline" 2>/dev/null | cut -c1-80))"; cq_f=1 ;;
            /usr/local/*)
                if [ -f "$BASE" ] && ! grep -q -F "LOCAL=$cq_e " "$BASE"; then say "  !! pid $cq_i runs from /usr/local and its file is NEW since the baseline: $cq_e"
                else say "     from /usr/local (added by a person; normal for developer tools): pid $cq_i $cq_e"; fi ;;
            */sh|*/dash|*/bash|*/python*|*/perl)
                # a script: the file it runs is in its command line, not in exe
                cq_a=$(tr '\000' '\n' < "$cq_d/cmdline" 2>/dev/null | sed -n '2,4p' | grep -E '^/(tmp|dev/shm|var/tmp|home|usr/local|mnt/stateful_partition|media)/' | first 1)
                # this script itself is not a finding
                case "$cq_a" in "$SCRIPT"|*/"${SCRIPT##*/}") cq_a='' ;; esac
                case "$cq_a" in
                    '') ;;
                    /usr/local/*) if [ -f "$BASE" ] && ! grep -q -F "LOCAL=$cq_a " "$BASE"; then say "  !! pid $cq_i runs a script from /usr/local that is NEW since the baseline: $cq_a"; fi ;;
                    *) say "  !! pid $cq_i runs a script from $cq_a" ;;
                esac ;;
        esac
    done | sanitize | first 30 > "$(T cq)"
    cat "$(T cq)"; grep -q '!!' "$(T cq)" && cq_f=1; rm -f "$(T cq)"
    cq_s=$(cros_conn_lines | grep -E '^(bash|sh|dash|python[0-9.]*|perl|nc|ncat|socat|busybox|curl|wget) ' | first 6)
    [ -n "$cq_s" ] && { say "  !! a shell or script tool holds a network connection (this is what a reverse shell looks like):"; printf '%s\n' "$cq_s" | ind | sed 's/^/  /'; cq_f=1; }
    if [ "$cq_f" = 1 ]; then flag; nxt "save it (menu choice 5 takes a process ID), then: kill -9 <pid>"; else ok "no program runs from a temporary folder or a deleted file, and no shell holds a connection"; fi
}
crs_start() {
    sec crstart "What starts by itself: service jobs, /usr/local, shell files, cron"
    ct_f=0
    if cros_verity && ! cros_rootrw; then
        say "  The system disk is checked and read-only: the service jobs in /etc/init are the ones that shipped with it."
    else
        say "  !! The system disk can be WRITTEN (checking is off): service jobs, accounts and SSH settings can be changed."; ct_f=1
        for ct_j in /etc/init/*.conf /etc/init/*.override; do
            [ -f "$ct_j" ] || continue
            if [ -f "$BASE" ]; then
                grep -q -F "JOBFILE=$ct_j $(short "$ct_j")" "$BASE" && continue
                say "  !! service job file is new or changed since the baseline: $ct_j"
            fi
            grep -E '/usr/local/|/tmp/|/home/|/mnt/stateful|curl |wget | nc ' "$ct_j" 2>/dev/null | grep -v -E '^[[:space:]]*#' | first 2 | sanitize | sed "s|^|       look at $ct_j: |"
        done | first 24
    fi
    for ct_j in /usr/local/etc/init/*.conf; do [ -f "$ct_j" ] && { say "  !! service job file in /usr/local (a person put it there): $ct_j"; ct_f=1; }; done
    ct_n=$(ls /usr/local/bin /usr/local/sbin 2>/dev/null | grep -c .)
    say "  Programs in /usr/local/bin and /usr/local/sbin (the writable place for tools): $ct_n"
    if [ -f "$BASE" ]; then
        for ct_j in /usr/local/bin/* /usr/local/sbin/* /usr/local/etc/* /usr/local/etc/init/*; do
            [ -e "$ct_j" ] || continue
            if [ -f "$ct_j" ] && [ ! -L "$ct_j" ]; then ct_k="LOCAL=$ct_j $(fsize "$ct_j") $(mtime "$ct_j")"; else ct_k="LOCAL=$ct_j"; fi
            grep -q -x -F "$ct_k" "$BASE" && continue
            if grep -q -F "LOCAL=$ct_j " "$BASE" || grep -q -x -F "LOCAL=$ct_j" "$BASE"; then say "  !! CHANGED since the baseline: $ct_j   ($(fowner "$ct_j"))"; else say "  !! NEW since the baseline: $ct_j   ($(fowner "$ct_j"))"; fi
        done | sanitize | first 15 > "$(T ct)"
        [ -s "$(T ct)" ] && { cat "$(T ct)"; ct_f=1; }; rm -f "$(T ct)"
    else say "  (no baseline yet: after menu choice 1, every new or changed file there is shown here)"
    fi
    cros_shellfiles | while read -r ct_j; do
        ct_h=$(shellbad_lines "$ct_j" | first 3)
        [ -n "$ct_h" ] && { say "  !! $ct_j:"; printf '%s\n' "$ct_h" | cut -c1-160 | sanitize | sed 's/^/       line /'; }
    done > "$(T ct)"
    [ -s "$(T ct)" ] && { cat "$(T ct)"; ct_f=1; }; rm -f "$(T ct)"
    for ct_j in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f "$ct_j" ] && { say "  !! cron file (Chrome OS has none by default): $ct_j"; ct_f=1; }; done
    for ct_j in /etc/opt/chrome/policies/managed/*.json /etc/opt/chrome/policies/recommended/*.json; do
        [ -f "$ct_j" ] || continue
        say "  Chrome policy file: $ct_j"
        grep -E -i 'ExtensionInstallForcelist|ProxyServer|ProxyMode|ProxyPacUrl|HomepageLocation|RemoteAccessHost|DeveloperToolsAvailability' "$ct_j" 2>/dev/null | cut -c1-160 | sanitize | sed 's/^/  !!   /' | grep . && ct_f=1
    done
    if [ "$ct_f" = 1 ]; then flag; nxt "save a file you do not know (menu choice 5), then move it out of /usr/local/bin. A forced extension or a proxy in a policy file reads everything the browser does."
    else ok "nothing new in /usr/local, no odd line in a shell file, no cron file, no Chrome policy file"; fi
    return 0
}
crs_net() {
    sec crnet "Network settings and firewall"
    say "  DNS: $(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
    cn_h=$(grep -v -E '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -v -E '^(127\.0\.0\.1|::1)[[:space:]]+localhost')
    [ -n "$cn_h" ] && { say "  Extra lines in /etc/hosts:"; printf '%s\n' "$cn_h" | ind | sed 's/^/  /'; }
    cn_b=$(blocked_list | wc -l | tr -d ' ')
    if [ "${cn_b:-0}" -gt 0 ]; then
        cn_a=$(blocked_list | first 1)
        if iptables -C INPUT -s "$cn_a" -j DROP 2>/dev/null; then say "  Your $cn_b block(s) are in force."
        else say "  !! you have $cn_b saved block(s), but they are NOT in force (a reboot clears them). Put them back: sh mac30.sh block"; flag; fi
    fi
    ip -o link 2>/dev/null | grep -q PROMISC && { say "  !! an interface is in promiscuous mode (something is capturing traffic): $(ip -o link | awk -F': ' '/PROMISC/ {print $2}' | tr '\n' ' ')"; flag; }
    return 0
}
crs_temp() {
    sec crtemp "Temporary and download folders: where droppers land"
    ct=$(tmo 20 find /tmp /var/tmp /dev/shm /usr/local/tmp /home/chronos/user/Downloads /home/chronos/user/MyFiles -maxdepth 3 -type f \( -perm -100 -o -name '.*' -o -name '*.sh' -o -name '*.py' -o -name '*.elf' \) 2>/dev/null | grep -v -F "$VAULT" | first 20)
    if [ -n "$ct" ]; then printf '%s\n' "$ct" | while read -r ct_p; do say "  !! $ct_p   ($(fowner "$ct_p"), changed $(mins_ago "$ct_p") min ago)"; done | sanitize; flag; nxt "what is it? file <path> ; strings <path> | head. Save it (menu choice 5) before you remove it."
    else ok "no program, script or hidden file in the temporary and download folders"; fi
}
crs_talk() {
    sec crtalk "Talking out: programs connected to other machines right now"
    cros_conn_lines | grep -v -E ' (127\.|\[::1\])' | first 30 | ind
    return 0
}
crs_logins() {
    sec crlogins "Logins: who is on, and who got in"
    { who 2>/dev/null; ps -eo pid,user,args 2>/dev/null | grep -E '[s]shd: |[s]shd-session: '; } | cut -c1-140 | ind
    cl_t=$(T cl); cat /var/log/secure /var/log/messages 2>/dev/null | grep -E 'sshd.*(Accepted |Failed password|Invalid user)' > "$cl_t"
    cl_a=$(grep -c 'Accepted ' "$cl_t"); cl_b=$(grep -c -E 'Failed password|Invalid user' "$cl_t")
    say "  In /var/log/secure and /var/log/messages: ${cl_a:-0} accepted SSH logins, ${cl_b:-0} failed"
    grep 'Accepted ' "$cl_t" | tail -n 6 | cut -c1-170 | ind | sed 's/^/  /'
    cl_f=0
    for cl_i in $(grep 'Accepted ' "$cl_t" | grep -E -o 'from ([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '{print $2}' | sort -u); do outside "$cl_i" && { say "  !! a login came from $cl_i, which is outside your networks"; cl_f=1; }; done
    [ "${cl_b:-0}" -ge 20 ] && { say "  !! $cl_b failed SSH logins: someone is guessing passwords"; cl_f=1; }
    rm -f "$cl_t"
    [ "$cl_f" = 1 ] && { flag; nxt "trace the address (menu choice 4), then block it (8) if it is not the scoring engine."; }
    return 0
}
cros_checks() { crs_mode; crs_pass; crs_accounts; crs_ssh; crs_logins; crs_listen; crs_procs; crs_start; crs_net; crs_temp; crs_talk; }
cros_where() {
    say "== Where am I"
    say "  Name:    $HOST"
    say "  System:  $(cros_name)"
    say "  Time:    $(date)   ($(now_utc))"
    say "  Addresses:"; ip -4 -o addr 2>/dev/null | awk '$2 != "lo" {print "    " $2 " " $4}'
    say "  Gateway: $(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')   DNS: $(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
    say "  Developer mode: $(crossystem cros_debug 2>/dev/null)   system disk writable: $(cros_rootrw && say yes || say no)"
    [ -n "$OURNETS" ] && say "  Your networks: $OURNETS"
    return 0
}
cros_recon() {
    say "== Inventory of $HOST: $(cros_name)   $(date)"
    cros_where; cros_checks; summary
    if [ ! -f "$BASE" ]; then
        take_snapshot "$BASE"; cp "$BASE" "$VAULT/snap_${HOST}_$TS.txt"
        say ""; say "Baseline saved: $BASE"; say "Its seal: $(seal "$BASE")   <- write this on paper."
    else say ""; say "A baseline already exists (seal $(seal "$BASE")). It was NOT replaced."; fi
    touch "$VAULT/.stamp_$HOST"
}
cros_backup() {
    cb_o="$VAULT/backup_${HOST}_$TS.tar.gz"; cb_l=$(T cb); : > "$cb_l"
    say "== Backup of $HOST into the vault"
    for cb_p in /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d /etc/hosts /etc/init /etc/ssh /etc/opt/chrome/policies /etc/chrome_dev.conf /etc/lsb-release /usr/local/etc /usr/local/bin /root/.ssh /root/.bashrc /root/.profile /home/chronos/user/.ssh /home/chronos/user/.bashrc /home/chronos/user/.profile /mnt/stateful_partition/etc /usr/share/chromeos-ssh-config; do
        [ -e "$cb_p" ] || continue
        cb_k=$(du -sk "$cb_p" 2>/dev/null | awk '{print $1}')
        [ "${cb_k:-0}" -gt $((MAXMB * 1024)) ] && { say "  skipped $cb_p (over ${MAXMB} MB)"; continue; }
        say "$cb_p" >> "$cb_l"; say "  + $cb_p"
    done
    tar -czf "$cb_o" -T "$cb_l" 2>"$VAULT/.backup_errors.txt"; chmod 600 "$cb_o"; rm -f "$cb_l"
    iptables-save > "$VAULT/iptables_$TS.txt" 2>/dev/null
    if [ -s "$cb_o" ]; then say "Saved: $cb_o ($(du -h "$cb_o" | awk '{print $1}')), fingerprint $(short "$cb_o")"; autonote "backup made: $cb_o"; else say "The backup failed. See $VAULT/.backup_errors.txt"; fi
}
cros_hunt() {
    say "== Hunt on $HOST   $(date)   ($(cros_name))"
    ch_n="$VAULT/snap_${HOST}_$TS.txt"; take_snapshot "$ch_n"
    ch_l=$(ls -t "$VAULT"/snap_"${HOST}"_*.txt 2>/dev/null | grep -v -F "$ch_n" | first 1)
    ch_m=1440; [ -f "$VAULT/.stamp_$HOST" ] && ch_m=$(( $(mins_ago "$VAULT/.stamp_$HOST") + 2 )); [ "$ch_m" -gt 1440 ] && ch_m=1440
    say ""; say "== 1. What changed since the last hunt ($ch_m minutes ago)"
    if [ -n "$ch_l" ]; then show_diff "$ch_l" "$ch_n" && { CUR="Changes since the last hunt"; flag; }; else say "  (first hunt: nothing to compare with yet)"; fi
    say ""; say "== 2. Files changed in the last $ch_m minutes"
    tmo 40 find /etc /usr/local/bin /usr/local/etc /root /home/chronos/user/.ssh /mnt/stateful_partition/etc -maxdepth 3 -type f -cmin "-$ch_m" 2>/dev/null | grep -v -F "$VAULT" | first 40 | ind
    if [ -f "$BASE" ]; then say ""; say "== 3. Everything that changed since the start of the game (baseline seal $(seal "$BASE"))"; show_diff "$BASE" "$ch_n" | first 60; fi
    cros_checks; summary
    touch "$VAULT/.stamp_$HOST"
    ls -t "$VAULT"/snap_"${HOST}"_*.txt 2>/dev/null | tail -n +41 | while read -r ch_o; do rm -f "$ch_o"; done
}
cros_c2() {
    say "== Find C2 on $HOST: watching connections for 30 seconds..."
    cc=$(T cc); : > "$cc"; cc_i=0
    while [ "$cc_i" -lt 6 ]; do cros_conn_lines >> "$cc"; cc_i=$((cc_i + 1)); [ "$cc_i" -lt 6 ] && sleep 5; done
    grep -v -E ' (127\.|\[::1\])' "$cc" | sort | uniq -c | sort -rn | awk '{c = $1; $1 = ""; print "  " c "/6 " $0}' | sanitize | first 40
    grep -E '^(bash|sh|dash|python[0-9.]*|perl|nc|ncat|socat|busybox|curl|wget) ' "$cc" >/dev/null && { say "  !! a shell or script tool is in the list above: that is the one to check first."; nxt "ls -l /proc/<pid>/exe ; cat /proc/<pid>/cmdline | tr '\\0' ' ' ; save it (menu 5), then kill -9 <pid>"; }
    rm -f "$cc"
}
cros_fw_apply() { for cf_a in $(blocked_list); do iptables -C INPUT -s "$cf_a" -j DROP 2>/dev/null || iptables -I INPUT 1 -s "$cf_a" -j DROP; iptables -C OUTPUT -d "$cf_a" -j DROP 2>/dev/null || iptables -I OUTPUT 1 -d "$cf_a" -j DROP; done; }
cros_block() {
    if [ "$#" -eq 0 ]; then cros_fw_apply; say "The saved blocks are in force: $(blocked_list | tr '\n' ' ')"; return 0; fi
    for cb_a in "$@"; do
        valid_ip "$cb_a" || { say "  skipped $cb_a: not an IPv4 address or network"; continue; }
        is_protected "$cb_a" && { say "  REFUSED: $cb_a is (or contains) a protected address."; continue; }
        for cb_m in $(ip -4 -o addr 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}') $(ip route 2>/dev/null | awk '/^default/ {print $3}'); do in_net "$cb_m" "$cb_a" && { say "  REFUSED: $cb_a covers $cb_m, which is this device or its gateway."; continue 2; }; done
        [ -n "$SSH_CLIENT" ] && in_net "${SSH_CLIENT%% *}" "$cb_a" && { say "  REFUSED: $cb_a is the address you are logged in from."; continue; }
        grep -q "^$cb_a " "$VAULT/blocked.txt" 2>/dev/null || printf '%s blocked %s by %s\n' "$cb_a" "$(now_utc)" "${SUDO_USER:-root}" >> "$VAULT/blocked.txt"
        cros_fw_apply
        if iptables -C INPUT -s "$cb_a" -j DROP 2>/dev/null; then say "  BLOCKED in and out: $cb_a"; autonote "blocked $cb_a"; else say "  Could not set the block for $cb_a."; fi
    done
    say "  A reboot clears these rules. Afterwards run: sudo sh mac30.sh block"
}
cros_unblock() {
    for cu_a in "$@"; do
        iptables -D INPUT -s "$cu_a" -j DROP 2>/dev/null; iptables -D OUTPUT -d "$cu_a" -j DROP 2>/dev/null
        if grep -q "^$cu_a " "$VAULT/blocked.txt" 2>/dev/null; then grep -v "^$cu_a " "$VAULT/blocked.txt" > "$VAULT/blocked.txt.new.$$"; mv "$VAULT/blocked.txt.new.$$" "$VAULT/blocked.txt"; say "  unblocked: $cu_a"; autonote "unblocked $cu_a"; else say "  $cu_a was not blocked by this script."; fi
    done
}
cros_setpw() {   # the two passwords of a Chrome OS device in developer mode
    say "  The developer password guards sudo and the Ctrl+Alt+F2 login of chronos. You are asked twice; nothing shows."
    if have chromeos-setdevpasswd; then chromeos-setdevpasswd && { say "  Developer password set."; autonote "developer password set"; }
    else say "  chromeos-setdevpasswd is missing on this image."; fi
}
cros_rootpw() {
    if ! cros_rootrw; then
        say "  root's password is on the read-only system disk. Trying to make it writable (mount -o remount,rw /)..."
        mount -o remount,rw / 2>/dev/null
    fi
    if cros_rootrw; then say "  New password for root. You are asked twice; nothing shows."; passwd root && { say "  root's password changed."; autonote "root password changed"; }
    else say "  The system disk cannot be made writable (rootfs verification is on). Then root's password cannot be changed, but nobody can change system files either."
         say "  Use the developer password (above), and stop SSH if it is not scored: stop openssh-server"; fi
}
cros_harden() {
    say "== Harden $HOST (Chrome OS), one step at a time. Each step asks first."
    say "-- Step 1: the developer password"
    if [ -s "$DEVPW" ] && ! hash_is_test "$(cut -d: -f2 "$DEVPW" | first 1)"; then say "   Already set."; else yes_ask "   Set the developer password now?" && cros_setpw; fi
    say "-- Step 2: root's password"
    ch_ro=0; if cros_verity && ! cros_rootrw; then ch_ro=1; fi
    ch_open=0
    if hash_is_test "$(shadow_of root)"; then
        say "   root has the PUBLIC test password."
        if [ "$ch_ro" = 1 ]; then
            say "   It sits on the checked, read-only system disk, so it CANNOT be changed while this system runs."
            say "   It only works where someone can reach a login: over SSH (step 4 closes that) and at the keyboard (Ctrl+Alt+F2)."
            ch_open=1
        else yes_ask "   Change it now?" && cros_rootpw; hash_is_test "$(shadow_of root)" && ch_open=1; fi
    else say "   Not the test password."; fi
    say "-- Step 3: the public SSH test keys"
    ch_k=$(cros_keyfiles | sort -u)
    if [ -n "$ch_k" ]; then
        printf '%s\n' "$ch_k" | sed 's/^/   /'
        say "   Anyone with the public test keys logs in as root with these. If a scored check uses its OWN key, add that key back afterwards."
        if [ "$ch_ro" = 1 ]; then
            say "   They sit on the checked, read-only system disk, so they CANNOT be removed while this system runs. Step 4 closes the door instead."
            ch_open=1
        elif yes_ask "   Move these key files into the vault (SSH logins then need a password)?"; then
            cros_rootrw || mount -o remount,rw / 2>/dev/null
            printf '%s\n' "$ch_k" | while read -r ch_f; do
                cp -p "$ch_f" "$VAULT/removed_keys_${TS}_$(printf '%s' "$ch_f" | tr '/' '_')" 2>/dev/null
                if : > "$ch_f" 2>/dev/null; then say "   emptied: $ch_f"; else say "   could NOT change $ch_f. Stop SSH instead (step 4)."; fi
            done
            autonote "harden: SSH test keys removed"
        fi
    else say "   No key files."; fi
    say "-- Step 4: the SSH server"
    if pgrep -x sshd >/dev/null 2>&1; then
        say "   sshd is running. On Chrome OS nothing needs it unless SSH is scored."
        [ "$ch_open" = 1 ] && say "   The public password or keys above still work, so while sshd runs ANYONE on the network can log in as root."
        if yes_ask "   Stop sshd now (skip if SSH is scored; your own SSH session, if you use one, may end)?"; then
            stop openssh-server >/dev/null 2>&1 || initctl stop openssh-server >/dev/null 2>&1 || pkill -x sshd
            sleep 1
            if pgrep -x sshd >/dev/null 2>&1; then say "   It is still running."
            else
                # the job also opened port 22 in the firewall: close it again if the rule is still there
                while iptables -C INPUT -p tcp -m tcp --dport 22 -j ACCEPT 2>/dev/null; do iptables -D INPUT -p tcp -m tcp --dport 22 -j ACCEPT 2>/dev/null || break; done
                say "   Stopped. It comes back at the next boot: run this step again after every reboot."; autonote "harden: sshd stopped"
            fi
        elif [ "$ch_open" = 1 ] && [ -n "$(protected_list)" ]; then
            say "   SSH stays on. The next best thing: let ONLY your protected addresses (scoring engine) reach port 22."
            if yes_ask "   Close port 22 to everyone except the protected addresses?"; then
                # the DROP goes in first, then each allowed address is put above it
                if iptables -I INPUT 1 -p tcp --dport 22 -m state --state NEW -j DROP 2>/dev/null; then
                    for ch_a in $(protected_list); do iptables -I INPUT 1 -p tcp --dport 22 -s "$ch_a" -j ACCEPT 2>/dev/null; done
                    say "   Done. New SSH connections from other addresses are dropped (a reboot clears this)."
                else say "   The firewall refused the rule. Nothing was changed."; fi
                autonote "harden: port 22 limited to the protected addresses"
            fi
        fi
    else say "   sshd is not running."; fi
    say "-- Step 5: booting from USB"
    if [ "$(crossystem dev_boot_usb 2>/dev/null)" = 1 ]; then yes_ask "   Booting from USB is allowed. Turn it off?" && { crossystem dev_boot_usb=0 && say "   Off."; autonote "harden: USB boot off"; }; else say "   Already off."; fi
    say ""; say "Hardening pass finished. Check every scored service, then run a hunt (menu 2)."
}
cros_users() {
    say "== Accounts on $HOST (Chrome OS)"
    awk -F: '$3 == 0 || $7 !~ /(nologin|false)$/ {print "  " $1 "  UID " $3 "  " $7 "  " $6}' /etc/passwd
    say "  People sign in to Chrome OS with Google accounts; those are not in this list and cannot be changed from the shell."
    say ""; say "   1  Set the developer password (sudo and Ctrl+Alt+F2)      2  Change root's password      Enter  Back"
    ask "Choice:"
    case "$ANS" in 1) cros_setpw ;; 2) cros_rootpw ;; esac
}
cros_kick() {
    say "== Who is on $HOST"; { who 2>/dev/null; ps -eo pid,user,args 2>/dev/null | grep -E '[s]shd: |sshd-session: '; } | cut -c1-140 | ind
    ask "Process ID of the SSH session to end (the first number on its line; Enter = none):"
    case "$ANS" in ''|*[!0-9]*) return 0 ;; esac
    [ "$ANS" = "$$" ] && return 0
    kill -9 "$ANS" 2>/dev/null && { say "  Ended $ANS. They log straight back in while the password or key still works: change it (menu 10)."; autonote "killed session process $ANS"; }
}
cros_services() {
    say "== Services on $HOST (Chrome OS uses upstart: initctl list, status/start/stop <job>)"
    say "  Listening:"; cros_listen | awk -F'|' '{print "    " $1 " " $2 "  " $3}' | sanitize
    say "  Running jobs: $(cros_jobs_running | tr '\n' ' ' | fold -s -w 110 | sed '2,$s/^/    /')"
    ask "Type a job name to stop it (like openssh-server), or Enter to go back:"
    [ -n "$ANS" ] || return 0
    cs_j=$(printf '%s' "$ANS" | tr -cd 'A-Za-z0-9._-')
    cros_jobs_running | grep -q -x "$cs_j" || { say "No running job with that name."; return 0; }
    yes_ask "Stop $cs_j? (not if it is scored; it comes back at the next boot)" && { stop "$cs_j" 2>&1 | ind; autonote "stopped job $cs_j"; }
}
cros_bugs() {
    say "== Known weak spots on $HOST ($(cros_name))"
    crs_mode; crs_pass; crs_ssh
    say ""; say "  Version: $(lsbv CHROMEOS_RELEASE_DESCRIPTION). Chrome OS updates itself; a very old build number means no patches."
}
cros_clock() { say "== Clock on $HOST"; say "  Now: $(date)   ($(now_utc))"; say "  Chrome OS sets its own clock from the network (tlsdated). By hand, as root: date -u MMDDhhmmYYYY"; }
cros_logs() {
    say "== Logs on $HOST (Chrome OS keeps text files in /var/log)"
    for cl_f in /var/log/secure /var/log/messages /var/log/net.log; do
        [ -f "$cl_f" ] || continue
        say ""; say "  $cl_f: SSH and sudo lines (the newest 15)   by hand: grep -E 'sshd|sudo' $cl_f | tail"
        grep -E 'sshd|sudo|su\[|Accepted |Failed password|Invalid user' "$cl_f" 2>/dev/null | tail -n 15 | cut -c1-200 | ind
    done
}
cros_cheat() {
    cat <<'CH'
  -- Chrome OS from the shell (developer mode only)
  crossystem cros_debug          1 = developer mode            cat /etc/lsb-release     version, board, test image or not
  chromeos-setdevpasswd          set the developer password (sudo, Ctrl+Alt+F2 login)
  passwd root                    root's password (the system disk must be writable: mount -o remount,rw /)
  initctl list | grep running    services (upstart)            status / start / stop <job>      stop openssh-server
  ss -tulnp                      listening ports               ss -tnp state established        open connections
  iptables -S                    firewall rules                iptables -I INPUT 1 -s <address> -j DROP     block an address
  ls -la /usr/local/bin          what a person installed (the system disk itself is read-only)
  cat /root/.ssh/authorized_keys /usr/share/chromeos-ssh-config/keys/authorized_keys      SSH keys (test images ship public ones)
  grep -E 'sshd|sudo' /var/log/secure /var/log/messages | tail                            logins and sudo
  ls /etc/opt/chrome/policies/managed          Chrome policy files (forced extensions, proxy)
  A reboot clears iptables rules and brings stopped services back. Changes under /usr/local and /home stay.
CH
}
cros_sos() {
    say "== SOS on $HOST   $(date '+%H:%M:%S')"
    say "1. Who is on:"; { who 2>/dev/null; ps -eo pid,user,args 2>/dev/null | grep -E '[s]shd: |sshd-session: '; } | cut -c1-120 | ind
    crs_listen; crs_procs; crs_talk
    say ""; say "What to do: a) save the program (menu 5)  b) kill -9 <pid>  c) block the address (menu 8)  d) change the passwords (menu 10)  e) tell your lead"
    summary
}
cros_learn() {
    case "$1" in
        crmode) l_c='crossystem cros_debug ; cat /etc/lsb-release ; cat /proc/cmdline | tr " " "\n" | grep verity' ; l_w='developer mode is the only way to a shell on Chrome OS. A test image adds a public password and public keys on top.' ;;
        crpass) l_c='grep root /etc/shadow ; ls -l /mnt/stateful_partition/etc/devmode.passwd' ; l_w='the test password is printed in the public Chromium OS documentation. Red team tries it first.' ;;
        craccounts) l_c="awk -F: '\$3 == 0 || \$7 !~ /nologin|false/' /etc/passwd" ; l_w='an extra UID 0 account is root under another name.' ;;
        crssh) l_c='pgrep -a sshd ; cat /root/.ssh/authorized_keys /usr/share/chromeos-ssh-config/keys/authorized_keys' ; l_w='the test keys are public: anyone can download the matching private key and log in as root.' ;;
        crlisten) l_c='ss -tulnp ; iptables -S INPUT' ; l_w='every listening port the firewall lets in is a door.' ;;
        crprocs) l_c='ls -l /proc/*/exe 2>/dev/null | grep -E "/tmp/|/home/|deleted|/usr/local/"' ; l_w='the system disk is read-only and signed, so red team'"'"'s programs run from /usr/local, /tmp or /home.' ;;
        crstart) l_c='ls -la /etc/init /usr/local/bin ; cat /home/chronos/user/.bashrc ; ls /etc/opt/chrome/policies/managed' ; l_w='a changed service job, a file in /usr/local or a Chrome policy file comes back at every boot.' ;;
        crnet) l_c='cat /etc/resolv.conf /etc/hosts ; iptables -S' ; l_w='a changed DNS server or hosts line sends traffic to red team.' ;;
        crtemp) l_c='ls -la /tmp /dev/shm /home/chronos/user/Downloads' ; l_w='droppers land here.' ;;
        crtalk) l_c='ss -tnp state established' ; l_w='an agent has to call home.' ;;
        crlogins) l_c='grep -E "Accepted|Failed" /var/log/secure | tail' ; l_w='know who got in, and from where.' ;;
        last) l_c="ls -t $VAULT/snap_* ; diff <older> <newer>" ; l_w='shows only the newest changes.' ;;
        *) l_c='' ;;
    esac
}

# ================================================================ menu and modes
do_shell() {
    say "A plain root shell. Type exit to come back to the menu."
    if [ -x /bin/zsh ] && [ "$OS" = mac ]; then PS1='mac30 shell (exit = back) %~ # ' /bin/zsh -f
    elif [ -x /bin/bash ]; then PS1='mac30 shell (exit = back) \w # ' /bin/bash --norc --noprofile
    else PS1='mac30 shell (exit = back) # ' /bin/sh; fi
}
os_line() { if [ "$OS" = mac ]; then mac_name; else cros_name; fi; }
menu_header() {
    say ""
    say "======================================================================"
    say "mac30 on $HOST ($(os_line))   $(date '+%H:%M')"
    if [ -f "$BASE" ]; then
        say "Baseline: made $(hm_of "$(mtime "$BASE")"), seal $(seal "$BASE") (must match your paper)"
        if [ -f "$VAULT/.stamp_$HOST" ]; then
            mh_a=$(mins_ago "$VAULT/.stamp_$HOST"); mh_w=minutes; [ "$mh_a" = 1 ] && mh_w=minute
            if [ "$mh_a" -ge 30 ]; then say "Last hunt: $mh_a $mh_w ago  <- time to hunt (choice 2)"; else say "Last hunt: $mh_a $mh_w ago"; fi
        else say "No hunt yet. Hunt every 30 minutes (choice 2)."; fi
    else say "No baseline yet: start with choice 1."; fi
    if [ -n "$OURNETS" ]; then say "Your networks: $OURNETS"; else say "Your networks: not set (choice N)"; fi
    if [ -n "$LEARN" ]; then say "Learn mode: ON: each check shows the command behind it"; else say "Learn mode: off"; fi
    [ -s "$PROTECT" ] || say "Protected addresses: none yet. Add the scoring engine and Black Team box (P)."
    [ "$OS" = mac ] && { fda_ok || say "Terminal has NO Full Disk Access: some checks will see less (see the top of this script)."; }
    say "----------------------------------------------------------------------"
    say "  1  Start of game: inventory, baseline and backup   (read only; saves copies)"
    say "  2  Hunt: what changed? Run every 30 minutes         (read only)"
    say "  3  Find C2: programs calling out (takes 30 seconds) (read only)"
    say "  4  Trace an address: where has it shown up?        (read only)"
    say "  5  Save evidence: copy a suspicious file safely     (the original is not touched)"
    say "  6  Write a team note: what you changed and why"
    say "  7  Show the team notes"
    say "  8  Block an address, in and out                    CHANGES the firewall"
    say "  9  Unblock an address                              CHANGES the firewall"
    say " 10  Harden this box, one step at a time (each step asks first)  CHANGES (28 puts it back)"
    say " 11  Users: look, lock, unlock, new password, admin rights, delete   CHANGES only if you say yes"
    say " 12  New admin account for your team                 CHANGES: adds one account"
    say " 13  Kick someone off: end their sessions, lock, block   CHANGES"
    say " 14  Services: what is DOWN, what listens, sharing on/off   (read only until you say yes)"
    say " 15  Known bugs: old versions and loose settings red team uses   (read only)"
    say " 16  Domain check: is the directory (AD) the real problem?      (read only)"
    say " 17  Restore a file or folder from the start-of-game backup     CHANGES that file (bad copy saved)"
    say " 18  Find where a password is written down                      (read only)"
    say " 19  Incident facts for a report (your team writes the report)   (read only; saves a facts file)"
    say " 20  Scrub a leaked password out of the history files           CHANGES history files"
    say " 21  Install updates in the background, or see how they are going   CHANGES (ask your lead)"
    say " 22  Clock and time zone: check it, sync it, set the zone       CHANGES only if you say yes"
    say " 23  Fresh copy of this script: destroy this file and download a clean one   CHANGES this script file"
    say " 24  Cheat sheet: the commands for THIS system, by topic         (read only)"
    say " 25  Logs: the important ones, most important first, each one named   (read only)"
    say " 26  Where am I: this box's name, system, addresses, who is logged in   (read only)"
    say " 27  Put the packet filter back the way it was (removes every block)   CHANGES the firewall"
    say " 28  Undo the hardening steps                                   CHANGES"
    say " 29  Lock the firewall down: only the ports you name can be reached   CHANGES the firewall (removes itself unless you confirm)"
    say "  S  SOS: something is wrong RIGHT NOW (start here when unsure)"
    say "  V  Read the last result again, one screen at a time"
    say "  P  Protect addresses that must never be blocked (scoring engine, Black Team box)"
    say "  N  Set your team's networks (from the packet)"
    say "  L  Learn mode on/off"
    say "  T  A plain shell (type exit to come back here)"
    say "  Q  Quit"
    say "Type a choice and press Enter:"
}
do_menu() {
    need_root; mac_version
    [ -z "$LEARN" ] && LEARN=1
    [ "$LEARN" = 0 ] && LEARN=''
    while :; do
        FOUND='' NFOUND=0
        menu_header
        read -r ch || exit 0
        case "$ch" in
            1) ( do_recon; say ""; do_backup ) | keep; pause ;;
            2) ( do_hunt ) | keep; pause ;;
            3) ( do_c2 ) | keep; pause ;;
            4) ask "Which address do you want to trace? (IPv4, like 10.1.1.50)"; [ -n "$ANS" ] && ( do_trace "$ANS" ) | keep; pause ;;
            5) ask "Full path of the suspicious file, or a process ID:"; [ -n "$ANS" ] && ( do_evidence "$ANS" ) | keep; pause ;;
            6) ask "Type the note and press Enter (example: changed the password of admin; removed /Library/LaunchDaemons/x.plist):"
               [ -n "$ANS" ] && ( do_note "$ANS" ) | keep; pause ;;
            7) ( do_notes ) | keep; pause ;;
            8) ask "Which address do you want to BLOCK, in and out? Never the scoring engine."
               mb_a=$ANS
               if [ -n "$mb_a" ]; then ask "Block $mb_a in and out of $HOST? Type yes to go ahead:"; [ "$ANS" = yes ] && ( do_block "$mb_a" ) | keep; fi; pause ;;
            9) say "Blocked now: $(blocked_list | tr '\n' ' ')"; ask "Which address do you want to unblock? (Enter = none)"
               [ -n "$ANS" ] && ( do_unblock "$ANS" ) | keep; pause ;;
            10) do_harden; pause ;;
            11) do_ug ;;
            12) do_newadmin; pause ;;
            13) do_kick; pause ;;
            14) do_services ;;
            15) ( do_bugs ) | keep; pause ;;
            16) ( do_domain ) | keep; pause ;;
            17) do_restore; pause ;;
            18) ( do_findpass ) | keep; pause ;;
            19) ( do_facts ) | keep; pause ;;
            20) do_scrub; pause ;;
            21) do_update; pause ;;
            22) do_clock; pause ;;
            23) do_refresh; pause ;;
            24) do_cheat ;;
            25) do_logs ;;
            26) ( do_where ) | keep; pause ;;
            27) do_fwrestore; pause ;;
            28) do_undo_harden; pause ;;
            29) do_lockdown; pause ;;
            [Ss]) ( do_sos ) | keep; pause ;;
            [Vv]) do_view; say ""; say "Press Enter to go back to the menu."; read -r _ || exit 0 ;;
            [Pp]) ask "Addresses to protect from blocks (scoring engine, Black Team box), separated by spaces, or Enter to list:"
                  # shellcheck disable=SC2086
                  ( do_protect $ANS ) | keep; pause ;;
            [Nn]) ask "Your team's networks from the packet, separated by spaces (like 10.1.1.0/24 192.168.1.0/24):"
                  if [ -n "$ANS" ]; then
                      # shellcheck disable=SC2086
                      do_nets $ANS && OURNETS=$(cat "$VAULT/ournets.txt" 2>/dev/null)
                  fi; pause ;;
            [Ll]) if [ -n "$LEARN" ]; then LEARN=''; else LEARN=1; fi ;;
            [Tt]) do_shell ;;
            [Qq]) exit 0 ;;
            '') ;;
            *) say "Pick one of the choices in the list." ;;
        esac
    done
}

usage() {
    say "mac30.sh - run it with no mode for the menu:  sudo sh mac30.sh"
    say ""
    say "Usage: sudo sh mac30.sh MODE"
    say "  recon         inventory + baseline (read only)"
    say "  backup        tar of configs, launchd jobs, account files, web roots, shell files (skips what is missing)"
    say "  all           recon, then backup"
    say "  hunt          what changed since the last hunt, plus every check (run every 30 minutes)"
    say "  c2            programs calling out (watches for 30 seconds)"
    say "  trace IP      where an address shows up: connections, logins, logs"
    say "  evidence F    copy a suspicious file (or a process ID's program) into the vault with its fingerprint"
    say "  note \"text\"   add a line to the team notes;  notes  shows them"
    say "  nets NETS     save your team's networks, like: nets 10.1.1.0/24 192.168.1.0/24"
    say "  protect IP    addresses that must never be blocked;  unprotect IP"
    say "  block IP      cut an address off, in and out (no IP: put the saved blocks back);  unblock IP"
    say "  lockdown      only the ports you name can be reached; optional limit on what goes out (asks, tests, removes itself unless you confirm)"
    say "  fwrestore     put the packet filter back the way it was"
    say "  harden        harden the box one step at a time (each step asks);  undo-harden"
    say "  users         accounts: look, lock, unlock, new password, admin rights, delete"
    say "  newadmin      a new admin account for your team"
    say "  kick          end someone's sessions, lock, block"
    say "  services      what is down, what listens, sharing services on/off"
    say "  bugs          old versions and loose settings"
    say "  domain        is the directory (AD) the real problem"
    say "  restore PATH  put a file back from the start-of-game backup"
    say "  findpass      where a password is written down;  scrub  removes a leaked one from the histories"
    say "  facts         facts for an incident report (your team writes the report)"
    say "  update        install updates in the background"
    say "  clock         check, sync and set the clock and time zone"
    say "  refresh       destroy this file and download a clean copy"
    say "  cheat         the commands for this system, by topic;  logs  the important logs"
    say "  where         this box's name, system and addresses;  sos  something is wrong right now"
    say "  learn MODE    the same, and each check shows the plain command behind it (example: learn hunt)"
    say ""
    say "Built for macOS 10.11 and later (Intel and Apple silicon) and for Chrome OS in developer mode."
    say "The vault is $VAULT (root only). Use another: VAULT=/other/dir sudo sh mac30.sh ..."
}

if [ "$OS" = other ]; then
    say "mac30.sh is for macOS and for Chrome OS in developer mode. This is $(uname -s 2>/dev/null)."
    say "On Linux and BSD use first30.sh. On Windows use first30.ps1. On routers and firewalls use edge30.sh."
    exit 1
fi
MODE=${1:-menu}
[ "$#" -gt 0 ] && shift
if [ "$MODE" = learn ]; then LEARN=1; MODE=${1:-menu}; [ "$#" -gt 0 ] && shift; fi
case "$MODE" in
    menu) do_menu ;;
    recon) do_recon ;;
    backup) do_backup ;;
    all) do_recon; say ""; do_backup ;;
    hunt) do_hunt ;;
    c2) do_c2 ;;
    trace) do_trace "$@" ;;
    evidence) do_evidence "$@" ;;
    note) do_note "$@" ;;
    notes) do_notes ;;
    nets) do_nets "$@" ;;
    protect) do_protect "$@" ;;
    unprotect) do_unprotect "$@" ;;
    block) do_block "$@" ;;
    unblock) do_unblock "$@" ;;
    fwrestore) do_fwrestore ;;
    lockdown) do_lockdown ;;
    harden) do_harden ;;
    undo-harden) do_undo_harden ;;
    users) do_ug ;;
    newadmin) do_newadmin ;;
    kick) do_kick ;;
    services) do_services ;;
    bugs) do_bugs ;;
    domain) do_domain ;;
    restore) do_restore "$@" ;;
    findpass) do_findpass ;;
    scrub) do_scrub ;;
    facts) do_facts ;;
    update) do_update ;;
    clock) do_clock ;;
    refresh) do_refresh ;;
    cheat) do_cheat ;;
    logs) do_logs ;;
    where) do_where ;;
    sos) do_sos ;;
    -h|--help|help) usage ;;
    *) say "Unknown mode: $MODE"; say ""; usage; exit 1 ;;
esac
