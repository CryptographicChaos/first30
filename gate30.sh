#!/bin/sh
# gate30.sh - the first 30 minutes on a router or firewall.
# Written and maintained by kernel.panic.
#
# Two ways to use it:
#   ON the router, when it has a shell: Linux routers (iptables or nftables), OpenWrt,
#   pfSense, OPNsense, FreeBSD and OpenBSD with pf, VyOS, EdgeOS.
#   FROM any Linux or BSD box, for routers that only have their own command line:
#   Cisco IOS and ASA, FortiOS, PAN-OS, Junos, MikroTik RouterOS. The script sends the
#   router's own commands over SSH. The password is typed into ssh, never into this script.
#
# It uses sh and the router's own tools only. Nothing is installed.
#   sh gate30.sh            the menu
#   sh gate30.sh MODE       one job: where backup hunt accounts firewall doors protect
#                           block unblock logs restore cheat remote refresh lockdown talk
#                           sessions sos facts tricks note notes shell
# Read only unless a line says CHANGES, and every change asks first.

G30_SRC='https://raw.githubusercontent.com/cryptographicchaos/first30/main/gate30.sh'
PATH=$PATH:/sbin:/usr/sbin:/usr/local/sbin:/usr/local/bin:/opt/vyatta/bin:/opt/vyatta/sbin
export PATH
umask 077
HOST=$(hostname 2>/dev/null | cut -d. -f1)
[ -n "$HOST" ] || HOST=$(cut -d. -f1 /proc/sys/kernel/hostname 2>/dev/null)
[ -n "$HOST" ] || HOST=router
VAULT=''

say() { printf '%s\n' "$*"; }
line_n() { case "$1" in ''|*[!0-9]*) return 1 ;; *[!0]*) sed -n "${1}p" ;; *) return 1 ;; esac; }   # line_n N < FILE : line N of it. Nothing for 0: some sed programs take 0 as every line
have() { command -v "$1" >/dev/null 2>&1; }
strip() { tr -d '\000-\010\013-\037\177'; }
now_utc() { date -u '+%Y-%m-%d %H:%M:%SZ'; }
ask() { printf '%s ' "$1"; ANS=''; read -r ANS || ANS=''; }
yes_ask() { ask "$1 Type yes to go ahead (anything else skips):"; [ "$ANS" = yes ]; }
need_root() { [ "$(id -u 2>/dev/null)" = 0 ] && return 0; say "This needs root. Become root first (su -, or sudo sh gate30.sh), then run it again."; return 1; }
sha_of() {
    if have sha256sum; then sha256sum "$1" 2>/dev/null | cut -c1-64
    elif have sha256; then sha256 -q "$1" 2>/dev/null
    elif have shasum; then shasum -a 256 "$1" 2>/dev/null | cut -c1-64
    elif have openssl; then openssl dgst -sha256 "$1" 2>/dev/null | sed 's/.*= *//'
    else cksum "$1" 2>/dev/null | cut -d' ' -f1,2; fi
}
note() { [ -n "$VAULT" ] || return 0; printf '%s  %s  %s\n' "$(now_utc)" "$HOST" "$*" >> "$NOTES"; }

# page FILE : one screen at a time. Consoles on a range often cannot scroll back.
page() {
    if [ ! -t 0 ]; then strip < "$1"; return 0; fi
    pg_h=22; pg_w=79
    pg_s=$(stty size 2>/dev/null < /dev/tty)
    case "${pg_s%% *}" in ''|*[!0-9]*) ;; *) [ "${pg_s%% *}" -gt 8 ] && pg_h=$((${pg_s%% *} - 3)) ;; esac
    case "${pg_s##* }" in ''|*[!0-9]*) ;; *) [ "${pg_s##* }" -gt 20 ] && pg_w=$((${pg_s##* } - 1)) ;; esac
    # a line wider than the screen takes more than one row: cut it here, so a screen is a screen
    pg_f="$VAULT/.pg.$$"
    awk -v w="$pg_w" '{ l = $0
        while (length(l) > w) {
            c = w; for (i = w; i > w / 2; i--) if (substr(l, i, 1) == " ") { c = i; break }
            print substr(l, 1, c); l = "      " substr(l, c + 1)
        }
        print l }' "$1" > "$pg_f" 2>/dev/null
    [ -s "$pg_f" ] || { strip < "$1"; rm -f "$pg_f"; return 0; }
    pg_n=$(wc -l < "$pg_f" | tr -d ' ')
    if [ "$pg_n" -le "$pg_h" ]; then strip < "$pg_f"; rm -f "$pg_f"; return 0; fi
    pg_i=1
    while [ "$pg_i" -le "$pg_n" ]; do
        pg_e=$((pg_i + pg_h - 1))
        sed -n "${pg_i},${pg_e}p" "$pg_f" | strip
        [ "$pg_e" -ge "$pg_n" ] && break
        ask "-- line $pg_e of $pg_n.   Enter = next screen   B = back   Q = stop --"
        case "$ANS" in q|Q) rm -f "$pg_f"; return 0 ;; b|B) pg_i=$((pg_i - pg_h)); [ "$pg_i" -lt 1 ] && pg_i=1 ;; *) pg_i=$((pg_e + 1)) ;; esac
    done
    rm -f "$pg_f"
    say "-- end --"
}
# paged FUNCTION [ARGS] : run something that only prints, then show it a screen at a time
paged() { "$@" > "$VAULT/.out.$$" 2>&1; cp "$VAULT/.out.$$" "$VAULT/last_screen.txt" 2>/dev/null; page "$VAULT/.out.$$"; rm -f "$VAULT/.out.$$"; }

vault_init() {
    [ -n "$VAULT" ] && return 0
    for vi_v in "$GATE_VAULT" /config/gate30 /root/gate30 /var/gate30 /tmp/gate30; do
        [ -n "$vi_v" ] || continue
        case "$vi_v" in /config/*) { [ -d /config ] && [ -x /opt/vyatta/bin/vyatta-op-cmd-wrapper ]; } || continue ;; esac
        if mkdir -p "$vi_v" 2>/dev/null && [ -w "$vi_v" ]; then VAULT=$vi_v; chmod 700 "$vi_v" 2>/dev/null; break; fi
    done
    [ -n "$VAULT" ] || { say "There is no folder this script can save into. Run it as root, or set GATE_VAULT=/some/folder first."; exit 1; }
    NOTES="$VAULT/notes.txt"; PROT="$VAULT/protected.txt"; BLOCKS="$VAULT/blocked.txt"; LOCKF="$VAULT/lockdown.conf"
    touch "$PROT" "$BLOCKS" 2>/dev/null
    case "$VAULT" in /tmp/*) say "[!] Saving into $VAULT. That folder is lost at reboot: copy it off this box." ;; esac
}

vop() { /opt/vyatta/bin/vyatta-op-cmd-wrapper "$@" 2>/dev/null; }
vcfg() {   # the configuration as set commands; the ways to get it differ between versions
    vc_o=$(vop show configuration commands | grep '^set ')
    [ -n "$vc_o" ] && { printf '%s\n' "$vc_o"; return 0; }
    if have cli-shell-api; then
        vc_o=$(cli-shell-api showCfg --show-active-only --show-commands 2>/dev/null | grep '^set ')
        [ -n "$vc_o" ] && { printf '%s\n' "$vc_o"; return 0; }
    fi
    [ -r /config/config.boot ] || return 0
    if have vyos-config-to-commands; then
        vc_o=$(vyos-config-to-commands < /config/config.boot 2>/dev/null)
        case "$vc_o" in set\ *) printf '%s\n' "$vc_o"; return 0 ;; esac
    fi
    cat /config/config.boot
}
# vrun FILE-OF-CONFIG-COMMANDS : VyOS and EdgeOS change their configuration in their own shell
vrun() {
    vr_s="$VAULT/.vy.$$"
    {
        say '#!/bin/vbash'
        say 'source /opt/vyatta/etc/functions/script-template'
        say 'configure'
        cat "$1"
        say 'commit'
        say 'exit'
    } > "$vr_s"
    chmod 700 "$vr_s"
    if [ "$(id -gn 2>/dev/null)" = vyattacfg ] || ! have sg; then vr_o=$(/bin/vbash "$vr_s" 2>&1); vr_r=$?
    else vr_o=$(sg vyattacfg -c "/bin/vbash $vr_s" 2>&1); vr_r=$?; fi
    rm -f "$vr_s"
    [ -n "$vr_o" ] && printf '%s\n' "$vr_o" | sed 's/^/  the router said: /'
    if printf '%s' "$vr_o" | grep -qiE 'locked|failed|error|not valid|invalid|cannot'; then
        printf '%s' "$vr_o" | grep -qi 'locked' && say "  Another change is being committed on this router right now. Wait a minute, then try again."
        return 1
    fi
    return "$vr_r"
}
cfg_user_raw() {   # name|scope|disabled|hash for each user kept in a pfSense or OPNsense configuration file
    awk '/<user[ >]/ {u = 1; n = ""; s = ""; d = ""; h = ""}
         u && /<name>/ {x = $0; gsub(/.*<name>|<\/name>.*/, "", x); n = x}
         u && /<scope>/ {x = $0; gsub(/.*<scope>|<\/scope>.*/, "", x); s = x}
         u && /<disabled/ && !/<disabled>0</ {d = " DISABLED"}
         u && /<(password|bcrypt-hash|sha512-hash)>/ {x = $0; gsub(/.*<(password|bcrypt-hash|sha512-hash)>|<\/.*/, "", x); h = x}
         /<\/user>/ {if (u && n != "") print n "|" s "|" d "|" h; u = 0}' /conf/config.xml 2>/dev/null
}
cfg_users() {   # the same users as text. The mark changes when the password changes; the password itself is not kept.
    cfg_user_raw | while IFS='|' read -r cu_n cu_s cu_d cu_h; do
        if [ -n "$cu_h" ]; then cu_m="password mark $(printf '%s' "$cu_h" | cksum | cut -d' ' -f1)"; else cu_m="no password set"; fi
        say "web page user: $cu_n (${cu_s:-user})$cu_d, $cu_m"
    done
}

detect() {
    OSK=$(uname -s 2>/dev/null); PLAT=unknown; PNAME=$OSK; FWK=none
    if [ -f /etc/openwrt_release ]; then
        PLAT=openwrt; PNAME="OpenWrt $(sed -n "s/^DISTRIB_RELEASE='\{0,1\}\([^']*\)'\{0,1\}$/\1/p" /etc/openwrt_release 2>/dev/null)"
    elif [ -x /opt/vyatta/bin/vyatta-op-cmd-wrapper ]; then
        PLAT=vyos; PNAME=VyOS
        { [ -x /usr/sbin/ubnt-hal ] || grep -qi 'edgeos\|ubnt\|edgerouter' /etc/version /opt/vyatta/etc/version 2>/dev/null; } && PNAME=EdgeOS
    elif [ "$OSK" = FreeBSD ] && [ -d /usr/local/opnsense ]; then
        PLAT=opnsense; PNAME="OPNsense $(opnsense-version 2>/dev/null | awk '{print $2}')"
    elif [ "$OSK" = FreeBSD ] && [ -f /conf/config.xml ] && grep -q '<pfsense' /conf/config.xml 2>/dev/null; then
        PLAT=pfsense; PNAME="pfSense $(cat /etc/version 2>/dev/null)"
    else
        case "$OSK" in
            FreeBSD|OpenBSD|NetBSD|DragonFly) PLAT=bsd; PNAME="$OSK $(uname -r 2>/dev/null)" ;;
            Linux) PLAT=linux; PNAME=$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null); [ -n "$PNAME" ] || PNAME=Linux ;;
        esac
    fi
    # GATE_PLAT=name names the kind of router when the guess above is wrong
    case "$GATE_PLAT" in openwrt|vyos|opnsense|pfsense|bsd|linux) PLAT=$GATE_PLAT ;; esac
    case "$PLAT" in
        pfsense|opnsense|bsd)
            if have pfctl && pfctl -si >/dev/null 2>&1; then FWK=pf
            elif have ipfw && ipfw list >/dev/null 2>&1; then FWK=ipfw; fi ;;
        linux|openwrt|vyos)
            dt_n=''
            have nft && dt_n=$(nft list ruleset 2>/dev/null | awk '$1 == "table" {f = $2; t = $3} /hook/ {if ((f != "ip" && f != "ip6") || (t != "filter" && t != "nat" && t != "mangle" && t != "raw" && t != "security")) {print "native"; exit}}')
            if [ "$dt_n" = native ]; then FWK=nft
            elif have iptables && iptables -S >/dev/null 2>&1; then FWK=iptables
            elif have nft && nft list ruleset >/dev/null 2>&1; then FWK=nft; fi ;;
    esac
}

valid_addr() {
    case "$1" in ''|*[!0-9a-fA-F:./]*) return 1 ;; 0.0.0.0*|::/0|::) return 1 ;; esac
    case "$1" in *.*.*.*|*:*:*) return 0 ;; esac
    return 1
}
my_addrs() {
    if have ip; then ip -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}'
    else ifconfig 2>/dev/null | awk '/inet6? / {a = $2; sub(/^addr:/, "", a); sub(/%.*/, "", a); print a}'; fi
}
my_gw() {
    if have ip; then ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "via") print $(i + 1)}'
    else netstat -rn 2>/dev/null | awk '$1 == "default" {print $2}'; fi
}
# may_block ADDRESS : 0 = fine to block. Refuses the addresses that must keep working.
may_block() {
    valid_addr "$1" || { say "  \"$1\" is not an address. Type it like 203.0.113.7 or 203.0.113.0/24."; return 1; }
    if grep -qxF "$1" "$PROT" 2>/dev/null; then say "  REFUSED: $1 is on the protected list (menu 7). It is never blocked."; return 1; fi
    mb_b=${1%/*}
    if grep -qxF "$mb_b" "$PROT" 2>/dev/null; then say "  REFUSED: $mb_b is on the protected list (menu 7). It is never blocked."; return 1; fi
    mb_h=$( { cat "$PROT" 2>/dev/null; my_addrs; my_gw; } | awk -v a="$1" "$AWKNET"'
        BEGIN { b = a; sub(/\/.*/, "", b); if (a !~ /\//) a = a "/32" }
        { e = $1; g = e; sub(/\/.*/, "", g); if (e !~ /\//) e = e "/32"
          if (innet(b, e) || innet(g, a)) { print $1; exit } }')
    if [ -n "$mb_h" ] && [ "$mb_h" != "$mb_b" ]; then
        if grep -qxF "$mb_h" "$PROT" 2>/dev/null; then say "  REFUSED: $1 overlaps $mb_h, which is on the protected list (menu 7)."; else say "  REFUSED: $1 holds $mb_h, which is this router's own address or its way out."; fi
        return 1
    fi
    for mb_a in $(my_addrs); do [ "$mb_a" = "$mb_b" ] && { say "  REFUSED: $mb_b is this router's own address."; return 1; }; done
    for mb_a in $(my_gw); do [ "$mb_a" = "$mb_b" ] && { say "  REFUSED: $mb_b is this router's way out (its default gateway). Blocking it cuts off everything."; return 1; }; done
    case "$mb_b" in 127.*|::1) say "  REFUSED: that is the router talking to itself."; return 1 ;; esac
    if [ -n "$SSH_CLIENT" ] && [ "${SSH_CLIENT%% *}" = "$mb_b" ]; then
        say "  CAREFUL: $mb_b is the address YOU are connected from. Blocking it cuts off this session."
        yes_ask "  Block your own connection anyway?" || return 1
    fi
    return 0
}

# ---------------------------------------------------------------- what the firewall holds, as text
owrt_fw_facts() {   # one line per section, no position numbers, without the rules this script made
    uci show firewall 2>/dev/null | awk '
        function out() { if (typ != "" && line !~ /name=.gate30-/) print typ ":" line; line = "" }
        { k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2); n = split(k, p, ".")
          if (n == 2) { out(); sec = p[2]; typ = v; next }
          if (p[2] != sec) { out(); sec = p[2]; typ = "section" }
          line = line " " p[3] "=" v }
        END { out() }'
}
own_out() { awk '/^table .*gate30/ {s = 1} s {if ($0 ~ /^}/) s = 0; next} /[Gg][Aa][Tt][Ee]30/ {next} {print}'; }
fw_rules() {
    case "$PLAT" in
        pfsense|opnsense|bsd) [ "$FWK" = pf ] && pfctl -sr 2>/dev/null; [ "$FWK" = ipfw ] && ipfw list 2>/dev/null ;;
        openwrt) owrt_fw_facts ;;
        vyos) vcfg | grep -E '^set (firewall|zone-policy|policy) ' ;;
        *) case "$FWK" in
               iptables) iptables -S 2>/dev/null; have ip6tables && ip6tables -S 2>/dev/null | sed 's/^/v6: /' ;;
               nft) nft list ruleset 2>/dev/null | sed -E 's/packets [0-9]+ bytes [0-9]+//g' ;;
           esac ;;
    esac
}
fw_nat() {
    case "$PLAT" in
        pfsense|opnsense|bsd) [ "$FWK" = pf ] && pfctl -sn 2>/dev/null; [ "$FWK" = ipfw ] && ipfw nat show config 2>/dev/null ;;
        openwrt) owrt_fw_facts | grep -E '^(redirect|nat):' ;;
        vyos) vcfg | grep -E '^set nat ' ;;
        *) case "$FWK" in
               iptables) iptables -t nat -S 2>/dev/null ;;
               nft) nft list ruleset 2>/dev/null | grep -E 'dnat|snat|masquerade|redirect' | sed -E 's/packets [0-9]+ bytes [0-9]+//g' ;;
           esac ;;
    esac
}
listeners() {   # protocol, address:port, program
    if have ss; then ss -tulnp 2>/dev/null | awk 'NR > 1 {p = $NF; if (p !~ /users:/) p = "-"; gsub(/users:\(\("|",.*/, "", p); print $1, $5, p}'
    elif have sockstat; then sockstat -46l 2>/dev/null | awk 'NR > 1 {print $5, $6, $2}'
    else netstat -tulnp 2>/dev/null | awk '/LISTEN|^udp/ {p = $NF; sub(/^[0-9]+\//, "", p); print $1, $4, p}'; fi
}
key_files() {
    for kf in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /etc/dropbear/authorized_keys /usr/home/*/.ssh/authorized_keys /config/auth/*.pub; do
        [ -f "$kf" ] && awk -v f="$kf" 'NF >= 2 && $1 !~ /^#/ {k = $2; if ($1 !~ /^(ssh-|ecdsa-|sk-)/) k = $3; print f ": " substr(k, length(k) - 15) " " $NF}' "$kf"
    done
}
pw_marks() {   # account names with a mark that changes when the password changes (the password itself is not kept)
    for pm_f in /etc/shadow /etc/master.passwd; do
        [ -r "$pm_f" ] || continue
        while IFS=: read -r pm_u pm_h pm_r; do
            case "$pm_h" in
                '') say "$pm_u: EMPTY password, logs in with no password"; continue ;;
                '!'*|'*'*|x) say "$pm_u: no password login"; continue ;;
            esac
            say "$pm_u: password mark $(printf '%s' "$pm_h" | cksum | cut -d' ' -f1)"
        done < "$pm_f"
        return 0
    done
}
startup_things() {
    for st_f in /etc/crontab /etc/rc.local /etc/rc.d/rc.local /etc/crontabs/* /var/spool/cron/crontabs/* /var/spool/cron/* /var/cron/tabs/* /etc/cron.d/* /etc/local.d/* /config/scripts/*; do
        [ -f "$st_f" ] && say "$st_f $(cksum < "$st_f" | cut -d' ' -f1)"
    done
    case "$PLAT" in pfsense|opnsense) grep -E '<(shellcmd|earlyshellcmd|command)>' /conf/config.xml 2>/dev/null | sed 's/^[[:space:]]*//' ;; esac
    [ "$PLAT" = vyos ] && vcfg | grep -E '^set system task-scheduler'
    return 0
}
config_marks() {
    for cm_f in /conf/config.xml /config/config.boot /etc/config/* /etc/pf.conf /etc/nftables.conf /etc/iptables/* /etc/sysconfig/iptables /etc/ssh/sshd_config /etc/passwd /etc/group /etc/sudoers /etc/doas.conf /etc/resolv.conf /etc/hosts /etc/network/interfaces /etc/sysctl.conf /etc/rc.conf /etc/dnsmasq.conf /etc/snmp/snmpd.conf; do
        [ -f "$cm_f" ] && say "$cm_f $(cksum < "$cm_f" | cut -d' ' -f1)"
    done
}
routes_now() {
    if have ip; then ip route show 2>/dev/null; else netstat -rn 2>/dev/null | awk 'NF >= 3 && $1 !~ /^(Routing|Destination|Internet)/ {print $1, $2, $NF}'; fi
}
facts() {   # facts DIR : the things worth comparing later, one text file each
    mkdir -p "$1"
    {
        awk -F: '{print "account " $1 " uid " $3 " shell " $NF}' /etc/passwd 2>/dev/null
        pw_marks
        case "$PLAT" in pfsense|opnsense) cfg_users ;; vyos) vcfg | grep -E '^set system login user' | awk '{print $1, $2, $3, $4, $5, $6, $7}' | sort -u ;; esac
        grep -E '^(wheel|sudo|admin|adm|operator|root):' /etc/group 2>/dev/null
    } > "$1/accounts.txt" 2>/dev/null
    key_files > "$1/keys.txt" 2>/dev/null
    fw_rules | own_out > "$1/rules.txt" 2>/dev/null
    fw_nat | own_out > "$1/nat.txt" 2>/dev/null
    routes_now > "$1/routes.txt" 2>/dev/null
    # a UDP socket on a high port is a program asking a question (time, names), not a door: it comes and goes
    listeners | awk '{n = $2; sub(/.*[:.]/, "", n); if ($1 ~ /^udp/ && n + 0 >= 32768) next; print}' | sort -u > "$1/listen.txt" 2>/dev/null
    startup_things > "$1/startup.txt" 2>/dev/null
    config_marks > "$1/config.txt" 2>/dev/null
}

# ---------------------------------------------------------------- 1 where am I
do_where() {
    say "== $HOST: $PNAME     $(date '+%Y-%m-%d %H:%M:%S %Z')"
    say "  kind of device: $PLAT     its firewall: $FWK     this script saves into: $VAULT"
    case "$PLAT" in
        vyos) vop show version | head -6 | sed 's/^/  /' ;;
        *) say "  kernel: $(uname -sr 2>/dev/null)     up: $(uptime 2>/dev/null | sed 's/.*up *//; s/, *[0-9]* user.*//')" ;;
    esac
    say ""
    say "-- Addresses of this router   (by hand: $(have ip && say 'ip -br a' || say ifconfig))"
    if have ip; then ip -o addr show 2>/dev/null | awk '$3 ~ /^inet/ && $4 !~ /^(127\.|::1|fe80)/ {print "  " $2 "   " $4}'
    elif have ifconfig; then ifconfig 2>/dev/null | awk '/^[a-z]/ {i = $1} /inet / {a = $2; sub(/^addr:/, "", a); if (a !~ /^127\./) print "  " i "   " a}'
    else say "  (this box has neither ip nor ifconfig to list them)"; fi
    say ""
    say "-- The way out   (by hand: $(have ip && say 'ip route' || say 'netstat -rn'))"
    dw_g=$(my_gw | tr '\n' ' ')
    say "  default gateway: ${dw_g:-NONE (this router has no way out)}"
    dw_f=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || sysctl -n net.inet.ip.forwarding 2>/dev/null)
    case "$dw_f" in 1) say "  it passes traffic between its networks: yes (it is acting as a router)" ;; 0) say "  it passes traffic between its networks: NO. If boxes behind it lost the outside, this is why." ;; esac
    say "  name servers: $(awk '/^nameserver/ {printf "%s ", $2}' /etc/resolv.conf 2>/dev/null)"
    say ""
    say "-- Logged in right now   (by hand: who)"
    dw_w=$(who 2>/dev/null)
    if [ -n "$dw_w" ]; then printf '%s\n' "$dw_w" | sed 's/^/  /'; else say "  (who shows nobody; that does not count web page logins)"; fi
    [ -n "$SSH_CLIENT" ] && say "  you are connected from: ${SSH_CLIENT%% *}"
    say ""
    if [ -e "$VAULT/first" ]; then say "-- Saved configuration: $(cat "$VAULT/first")   (hunt compares against it)"
    else say "-- No saved configuration yet. Do menu 2 before you change anything."; fi
    [ -s "$PROT" ] && say "-- Protected addresses (never blocked): $(tr '\n' ' ' < "$PROT")"
    [ -s "$BLOCKS" ] && say "-- Blocked by this script: $(tr '\n' ' ' < "$BLOCKS")"
    return 0
}

# ---------------------------------------------------------------- 2 start of game: save the configuration
do_backup() {
    need_root || return 1
    bk_d="$VAULT/snap-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$bk_d" || return 1
    say "== Saving this router's configuration into $bk_d"
    case "$PLAT" in
        openwrt)
            have sysupgrade && sysupgrade -b "$bk_d/openwrt-backup.tar.gz" >/dev/null 2>&1 && say "  saved: the whole configuration, the router's own way   (by hand: sysupgrade -b FILE)"
            uci export > "$bk_d/uci-export.txt" 2>/dev/null && say "  saved: every setting as text   (by hand: uci export)" ;;
        pfsense|opnsense)
            cp -p /conf/config.xml "$bk_d/config.xml" && say "  saved: /conf/config.xml (everything the web page sets)"
            pfctl -sr > "$bk_d/pf-rules.txt" 2>/dev/null; pfctl -sn > "$bk_d/pf-nat.txt" 2>/dev/null
            say "  saved: the rules as they run now   (by hand: pfctl -sr ; pfctl -sn)" ;;
        vyos)
            [ -f /config/config.boot ] && cp -p /config/config.boot "$bk_d/config.boot" && say "  saved: /config/config.boot (the configuration it boots with)"
            vcfg > "$bk_d/config-commands.txt" 2>/dev/null && say "  saved: the running configuration as set commands   (by hand: show configuration commands)" ;;
        bsd)
            tar czf "$bk_d/etc.tgz" /etc /usr/local/etc 2>/dev/null; [ -s "$bk_d/etc.tgz" ] && say "  saved: /etc and /usr/local/etc (every configuration file)"
            [ "$FWK" = pf ] && { pfctl -sr > "$bk_d/pf-rules.txt" 2>/dev/null; pfctl -sn > "$bk_d/pf-nat.txt" 2>/dev/null; say "  saved: the pf rules as they run now"; } ;;
        *)
            tar czf "$bk_d/etc.tgz" /etc 2>/dev/null; [ -s "$bk_d/etc.tgz" ] && say "  saved: /etc (every configuration file)"
            have iptables-save && iptables-save > "$bk_d/iptables.save" 2>/dev/null && [ -s "$bk_d/iptables.save" ] && say "  saved: the firewall as it runs now   (by hand: iptables-save)"
            have ip6tables-save && ip6tables-save > "$bk_d/ip6tables.save" 2>/dev/null
            have nft && nft list ruleset > "$bk_d/nft.ruleset" 2>/dev/null && [ -s "$bk_d/nft.ruleset" ] && say "  saved: the nftables rules as they run now   (by hand: nft list ruleset)" ;;
    esac
    facts "$bk_d/facts"
    ( cd "$bk_d" && for bk_f in *; do [ -f "$bk_f" ] && say "$(sha_of "$bk_f")  $bk_f"; done > FINGERPRINTS.txt )
    say "  saved: accounts, keys, rules, port forwards, routes, open ports and start-up jobs as text, for hunt"
    if [ ! -e "$VAULT/first" ]; then say "$bk_d" > "$VAULT/first"; say "  This is the FIRST copy. Hunt (menu 3) compares against it, and menu 11 can put it back."; fi
    say "$bk_d" > "$VAULT/last"
    note "saved the configuration: $bk_d"
    say ""
    say "  Next: copy it OFF this router. A copy that lives only here dies with the router."
    say "        from another box of ours:   scp -r root@<this router>:$bk_d ."
}

# ---------------------------------------------------------------- 3 hunt: what changed since the saved copy
do_hunt() {
    need_root || return 1
    hu_b=$(cat "$VAULT/first" 2>/dev/null)
    if [ -z "$hu_b" ] || [ ! -d "$hu_b/facts" ]; then
        say "No saved copy yet, so there is nothing to compare with. Do the start-of-game save (menu 2)."
        say "The checks below need no saved copy."
        do_tricks; return 0
    fi
    hu_n="$VAULT/.now.$$"
    facts "$hu_n"
    hu_h=0
    say "== What changed on $HOST since ${hu_b##*/}     $(date '+%H:%M:%S')"
    say "   + is new since then, - is gone since then"
    for hu_t in "accounts.txt|Accounts and passwords" "keys.txt|SSH keys (log in with no password)" "rules.txt|Firewall rules" "nat.txt|Port forwards and address rewrites" "routes.txt|Routes" "listen.txt|Open ports on the router itself" "startup.txt|Timed jobs and start-up scripts" "config.txt|Configuration files"; do
        hu_f=${hu_t%%|*}; hu_l=${hu_t#*|}
        hu_c=$( { awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "    + " $0}' "$hu_b/facts/$hu_f" "$hu_n/$hu_f"
                  awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "    - " $0}' "$hu_n/$hu_f" "$hu_b/facts/$hu_f"; } 2>/dev/null )
        if [ -n "$hu_c" ]; then
            hu_h=$((hu_h + 1)); say ""; say "[!] $hu_l: CHANGED"
            printf '%s\n' "$hu_c" | head -40
            [ "$(printf '%s\n' "$hu_c" | wc -l)" -gt 40 ] && say "    ... more. The full lists are in $hu_b/facts and menu 5."
        else say "[ok] $hu_l: the same"; fi
    done
    rm -rf "$VAULT/.now.$$"
    say ""
    if [ "$hu_h" = 0 ]; then say "Nothing changed. Run this again every 30 minutes."
    else
        say "$hu_h kinds of change. For each one: did we do it (menu N shows our notes)? If not, write down the time,"
        say "tell your lead, and put it back (menu 11, or by hand). A changed password mark means someone set a new password."
    fi
    note "hunt: $hu_h kinds of change since ${hu_b##*/}"
    do_tricks
}

# ---------------------------------------------------------------- 4 accounts and keys
accounts_show() {
    say "== Who can log in to $HOST"
    say "-- Accounts with root power (uid 0). Only root (and toor on BSD) belong here.   (by hand: awk -F: '\$3 == 0' /etc/passwd)"
    awk -F: '$3 == 0 {print "  " $1}' /etc/passwd 2>/dev/null
    say "-- Accounts with a login shell"
    awk -F: -v p="$PLAT" '$NF !~ /(nologin|false|sync|halt|shutdown)$/ && $NF != "" {if (p == "vyos" && $1 ~ /^(tacacs[0-9]+|radius_(priv_)?user)$/) {h++; next} print "  " $1 "   uid " $3 "   " $NF}
        END {if (h) print "  (" h " placeholder accounts that the router makes for TACACS and RADIUS logins are left out)"}' /etc/passwd 2>/dev/null
    say "-- Password state (the passwords themselves are never shown)"
    pw_marks | awk '{u = $1; sub(/:$/, "", u)}
        /EMPTY password/ {print "  [!] " u " has an EMPTY password: it logs in with NO password. Set one now."; n++; next}
        !/no password login/ {print "  " u " HAS a password"; n++}
        END {if (!n) print "  no account has a password set (or the password file could not be read)"; print "  every other account cannot log in with a password"}'
    case "$PLAT" in pfsense|opnsense) say "  On $PNAME the passwords that count are the ones of the web page users below (root is one of them)." ;; esac
    as_g=$(grep -E '^(wheel|sudo|admin|operator):' /etc/group 2>/dev/null)
    [ -n "$as_g" ] && { say "-- Admin groups"; printf '%s\n' "$as_g" | sed 's/^/  /'; }
    case "$PLAT" in
        pfsense|opnsense) say "-- Users of the web page (kept in /conf/config.xml)"; cfg_users | sed 's/^/  /' ;;
        vyos) say "-- Users in the router's configuration   (by hand: show configuration commands | match login)"
              vcfg | grep -E '^set system login user' | awk '{print "  " $5 "   " $6 " " $7}' | sort -u ;;
        openwrt) say "-- Web page (LuCI) logs in as root with root's password. SSH (dropbear) settings:"; uci show dropbear 2>/dev/null | sed 's/^/  /' ;;
    esac
    say "-- SSH keys: each one logs in with NO password. The name at the end of a key proves nothing."
    as_k=$(key_files)
    if [ -n "$as_k" ]; then printf '%s\n' "$as_k" | sed 's/^/  /'; else say "  none found"; fi
    return 0
}
do_accounts() {
    need_root || return 1
    paged accounts_show
    [ -t 0 ] || return 0
    say ""
    say "   1  Set a new password for an account   CHANGES (the router's own password prompt; typed hidden)"
    say "   Enter  nothing"
    ask "Choice:"
    [ "$ANS" = 1 ] || return 0
    say "  STOP if the scoring engine or the black team logs in with this account: file the change first."
    case "$PLAT" in
        pfsense)
            say "  pfSense keeps its users in its own configuration. Its own tool changes a password there."
            yes_ask "  Start pfSense's own password changer (pfSsh.php playback changepassword)?" || return 0
            pfSsh.php playback changepassword; note "ran the pfSense password changer" ;;
        opnsense)
            say "  OPNsense's own tool sets root's password, for the console, SSH and the web page."
            yes_ask "  Start it (opnsense-shell password)?" || return 0
            opnsense-shell password; note "ran the OPNsense root password tool" ;;
        vyos)
            say "  On $PNAME a password is set in the router's configuration. Type these at its own prompt:"
            say "      configure"
            say "      set system login user <name> authentication plaintext-password '<new password>'"
            say "      commit"
            say "      save"
            say "      exit"
            say "  The router stores it scrambled as soon as you commit. Menu T opens a shell to type them in." ;;
        *)
            ask "  Account name (Enter cancels):"
            da_u=$ANS; [ -n "$da_u" ] || return 0
            grep -q "^$da_u:" /etc/passwd 2>/dev/null || { say "  There is no account called $da_u."; return 0; }
            if passwd "$da_u"; then note "new password for $da_u"; say "  Done. Write it on paper. Pass it by voice only."
            else say "  The password was NOT changed."; fi ;;
    esac
}

# ---------------------------------------------------------------- 5 firewall
do_firewall() {
    say "== The firewall on $HOST ($FWK)"
    case "$PLAT:$FWK" in
        openwrt:*)
            say "-- Zones: what each side may do by default   (by hand: uci show firewall)"
            uci show firewall 2>/dev/null | awk -F= '/@zone\[[0-9]+\]\.(name|input|forward|output)=/ {print "  " $0}'
            say "-- Port forwards from outside to inside (redirects)"
            df_r=$(uci show firewall 2>/dev/null | grep -E '@redirect\[[0-9]+\]\.(name|src_dport|dest_ip|dest_port|enabled)=')
            if [ -n "$df_r" ]; then printf '%s\n' "$df_r" | sed 's/^/  /'; else say "  none"; fi
            say "-- Rules"
            uci show firewall 2>/dev/null | grep -E '@rule\[[0-9]+\]\.' | sed 's/^/  /' ;;
        vyos:*)
            say "-- Firewall and port forwards in the configuration   (by hand: show firewall ; show nat destination rules)"
            df_r=$(vcfg | grep -E '^set (firewall|nat|zone-policy) ')
            if [ -n "$df_r" ]; then printf '%s\n' "$df_r" | sed 's/^/  /'
            elif vcfg | grep -q '^set '; then say "  [!] NO firewall or NAT in the configuration: everything is passed."
            else
                say "  (this version did not give its configuration as set commands; these are the firewall and nat parts of the saved file)"
                df_r=$(awk '/^(firewall|nat|zone-policy) \{/ {p = 1} p {print "  " $0} p && /^\}/ {p = 0}' /config/config.boot 2>/dev/null)
                if [ -n "$df_r" ]; then printf '%s\n' "$df_r"; else say "  [!] NO firewall or NAT in the saved configuration: everything is passed."; fi
            fi ;;
        *:pf)
            say "-- State   (by hand: pfctl -si)"
            pfctl -si 2>/dev/null | head -3 | sed 's/^/  /'
            pfctl -si 2>/dev/null | grep -q 'Status: Enabled' || say "  [!] The firewall is DISABLED. Everything passes. Turn it on: pfctl -e"
            say "-- Port forwards and address rewrites   (by hand: pfctl -sn)"
            df_r=$(pfctl -sn 2>/dev/null); if [ -n "$df_r" ]; then printf '%s\n' "$df_r" | sed 's/^/  /'; else say "  none"; fi
            say "-- Rules, in the order they are read: $(pfctl -sr 2>/dev/null | grep -c '^block') block, $(pfctl -sr 2>/dev/null | grep -c '^pass') pass   (by hand: pfctl -sr)"
            pfctl -sr 2>/dev/null | sed 's/^/  /'
            say "-- Tables (lists of addresses the rules use)   (by hand: pfctl -sT ; pfctl -t NAME -T show)"
            pfctl -sT 2>/dev/null | sed 's/^/  /' ;;
        *:iptables)
            say "-- What happens to traffic no rule matches   (by hand: iptables -S | grep '^-P')"
            iptables -S 2>/dev/null | grep '^-P' | sed 's/^/  /'
            iptables -S 2>/dev/null | grep -q '^-P FORWARD ACCEPT' && ! iptables -S FORWARD 2>/dev/null | grep -qE -- '-j (DROP|REJECT)' && say "  [!] FORWARD passes everything and has no drop rule: nothing stands between the outside and the boxes behind."
            say "-- Port forwards and address rewrites   (by hand: iptables -t nat -S)"
            df_r=$(iptables -t nat -S 2>/dev/null | grep -vE '^-[PN] ')
            if [ -n "$df_r" ]; then printf '%s\n' "$df_r" | sed 's/^/  /'; else say "  none"; fi
            say "-- Rules, in the order they are read   (by hand: iptables -S)"
            iptables -S 2>/dev/null | grep -v '^-P' | sed 's/^/  /'
            if have ip6tables; then say "-- IPv6 rules   (by hand: ip6tables -S)"; ip6tables -S 2>/dev/null | sed 's/^/  /'; fi ;;
        *:nft)
            say "-- Chains and what each does with traffic no rule matches   (by hand: nft list ruleset)"
            nft list ruleset 2>/dev/null | awk '$1 == "table" {t = $2 " " $3} $1 == "chain" {c = $2} /hook/ {x = $0; sub(/^[ \t]*/, "", x); print "  " t " / " c ":  " x}'
            say "-- Port forwards and address rewrites"
            df_r=$(fw_nat); if [ -n "$df_r" ]; then printf '%s\n' "$df_r" | sed 's/^[ \t]*/  /'; else say "  none"; fi
            say "-- The whole rule set"
            nft list ruleset 2>/dev/null | sed 's/^/  /' ;;
        *:ipfw) say "-- Rules   (by hand: ipfw list)"; ipfw list 2>/dev/null | sed 's/^/  /' ;;
        *) say "  [!] No firewall this script knows was found running (looked for pf, ipfw, nftables, iptables)." ;;
    esac
    say ""
    say "Read it like this: a forward to port 22, 23, 80, 443 or 3389 of an inside box is a way in from outside. Is it in the packet?"
    say "A pass or ACCEPT rule from anywhere to anywhere near the top makes every rule under it useless."
    return 0
}

# ---------------------------------------------------------------- 6 doors: where the admin services listen
door_name() {
    case "$1" in
        22) say "SSH" ;; 23) say "TELNET: no encryption, passwords can be read on the wire" ;; 80) say "web page with no encryption" ;;
        443) say "web page (HTTPS)" ;; 161) say "SNMP: can read the whole configuration with the default community" ;;
        8080|8443|8000|4443|4433|4444|10000|9090) say "web admin page (check what it is)" ;; 8291) say "Winbox admin" ;; 8728|8729) say "router API" ;;
        53) say "DNS" ;; 67|68) say "DHCP" ;; 123) say "NTP (time)" ;; 500|4500) say "IPsec VPN" ;; 1194) say "OpenVPN" ;; 51820) say "WireGuard VPN" ;;
        179) say "BGP routing" ;; 2601|2604|2605) say "routing daemon console" ;; 514) say "syslog" ;; 21) say "FTP: no encryption" ;; 69) say "TFTP: no password at all" ;;
        *) say "" ;;
    esac
}
do_doors() {
    say "== Doors into $HOST itself: every port it listens on"
    say "   (by hand: $(have ss && say 'ss -tulnp' || { have sockstat && say 'sockstat -46l' || say 'netstat -tuln'; }))"
    listeners | sort -u | while read -r dd_p dd_a dd_g; do
        dd_n=${dd_a##*:}; dd_n=${dd_n##*.}
        dd_w=$(door_name "$dd_n")
        case "$dd_a" in 127.*|\[::1\]*|::1*|localhost*) dd_s="only from the router itself" ;; 0.0.0.0*|\**|\[::\]*|:::*|'*:'*) dd_s="on EVERY side, the outside too" ;; *) dd_s="only on ${dd_a%:*}" ;; esac
        say "  $dd_p port $dd_n   $dd_s   program: $dd_g${dd_w:+   <- $dd_w}"
    done
    case "$PLAT" in
        openwrt) say "-- SSH (dropbear) and web page (uhttpd) settings   (by hand: uci show dropbear ; uci show uhttpd)"
                 uci show dropbear 2>/dev/null | grep -E 'Interface|Port|PasswordAuth|RootPasswordAuth' | sed 's/^/  /'
                 uci show uhttpd 2>/dev/null | grep -E 'listen_http' | sed 's/^/  /' ;;
        pfsense|opnsense) say "-- Web page and SSH settings in /conf/config.xml"
                 awk '/<webgui>/ {w = 1} w && /<(protocol|port)>/ {x = $0; gsub(/^[ \t]*/, "", x); print "  web page " x} /<\/webgui>/ {w = 0} /<ssh>/ {s = 1} s && /<(enabled|enable|port|passwordauth)>/ {x = $0; gsub(/^[ \t]*/, "", x); print "  ssh " x} /<\/ssh>/ {s = 0}' /conf/config.xml 2>/dev/null ;;
        vyos) say "-- Services in the configuration   (by hand: show configuration commands | match service)"
              vcfg | grep -E '^set service (ssh|telnet|https|snmp|api)' | sed 's/^/  /' ;;
    esac
    say ""
    say "Telnet, FTP, TFTP and SNMP with a default community are the ones to raise with your lead first."
    say "Do NOT close the admin doors on the outside by yourself: the people who run the game may need them,"
    say "and a locked-out router means a reset. Strong passwords, and watching who is connected, come first."
    return 0
}

# ---------------------------------------------------------------- 7 8 9 protect, block, unblock
ipt() { ipt_a=$1; shift; case "$ipt_a" in *:*) ip6tables "$@" ;; *) iptables "$@" ;; esac; }
nft_bases() { nft list ruleset 2>/dev/null | awk '$1 == "table" {f = $2; t = $3} $1 == "chain" {c = $2} /hook/ {for (i = 1; i < NF; i++) if ($i == "hook") print f, t, c, $(i + 1)}'; }
nft_set_up() {
    nft list table inet gate30 >/dev/null 2>&1 && return 0
    nft -f - <<'EOT'
table inet gate30 {
    set bad4 { type ipv4_addr; flags interval; }
    set bad6 { type ipv6_addr; flags interval; }
    chain pre { type filter hook prerouting priority -300; policy accept; ip saddr @bad4 drop; ip6 saddr @bad6 drop; ip daddr @bad4 drop; ip6 daddr @bad6 drop; }
    chain out { type filter hook output priority -300; policy accept; ip daddr @bad4 drop; ip6 daddr @bad6 drop; }
}
EOT
}
pf_table() {
    pt_r=$(pfctl -sr 2>/dev/null)
    for pt_t in gate30_bad snort2c virusprot sshguard sshlockout; do
        printf '%s\n' "$pt_r" | grep -q "^block .*from <$pt_t" && { say "$pt_t"; return 0; }
    done
    return 1
}
owrt_rule() {   # owrt_rule NAME TARGET [option=value ...] : one firewall rule, placed first
    or_r=$(uci add firewall rule) || return 1
    uci set "firewall.$or_r.name=$1"; uci set "firewall.$or_r.target=$2"; uci set "firewall.$or_r.src=*"
    shift 2
    for or_o in "$@"; do uci set "firewall.$or_r.$or_o"; done
    uci reorder "firewall.$or_r=0"
}
owrt_drop_rules() {   # remove every rule this script made for one address
    while :; do
        od_s=$(uci show firewall 2>/dev/null | awk -v n="$1" -v q="'" '{k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2); gsub(q, "", v); if (k ~ /\.name$/ && v ~ /^gate30-[a-z]+-[a-z]+-/ && substr(v, length(v) - length(n) + 1) == n && substr(v, length(v) - length(n), 1) == "-") {split(k, p, "."); print p[2]; exit}}')
        [ -n "$od_s" ] || break
        uci delete "firewall.$od_s" || break
    done
}
owrt_apply() { uci commit firewall && { /etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || fw3 reload >/dev/null 2>&1; }; }

fw_allow() {   # fw_allow ADDRESS : 0 = an allow rule is now first, 2 = this router needs it done by hand
    case "$PLAT:$FWK" in
        openwrt:*)
            owrt_drop_rules "$1"
            owrt_rule "gate30-allow-in-$1" ACCEPT "src_ip=$1" && owrt_rule "gate30-allow-fwd-$1" ACCEPT "dest=*" "src_ip=$1" && owrt_rule "gate30-allow-to-$1" ACCEPT "dest=*" "dest_ip=$1" && owrt_apply ;;
        linux:iptables)
            for fa_c in INPUT FORWARD; do ipt "$1" -C "$fa_c" -s "$1" -j ACCEPT 2>/dev/null || ipt "$1" -I "$fa_c" 1 -s "$1" -j ACCEPT || return 1; done
            for fa_c in FORWARD OUTPUT; do ipt "$1" -C "$fa_c" -d "$1" -j ACCEPT 2>/dev/null || ipt "$1" -I "$fa_c" 1 -d "$1" -j ACCEPT || return 1; done ;;
        linux:nft)
            case "$1" in *:*) fa_k=ip6; fa_x=ip ;; *) fa_k=ip; fa_x=ip6 ;; esac
            fw_unallow "$1"
            nft_bases | while read -r fa_f fa_t fa_c fa_h; do
                [ "$fa_t" = gate30 ] && continue; [ "$fa_f" = "$fa_x" ] && continue
                case "$fa_f" in ip|ip6|inet) ;; *) continue ;; esac
                case "$fa_h" in
                    input) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k saddr "$1" accept comment '"gate30-protect"' ;;
                    forward) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k saddr "$1" accept comment '"gate30-protect"'; nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k daddr "$1" accept comment '"gate30-protect"' ;;
                    output) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k daddr "$1" accept comment '"gate30-protect"' ;;
                esac
            done
            nft list ruleset 2>/dev/null | grep 'gate30-protect' | grep -qF "$1" || return 3 ;;
        *:pf) pf_sync; return $? ;;
        *) return 2 ;;
    esac
}
fw_unallow() {
    case "$PLAT:$FWK" in
        openwrt:*) owrt_drop_rules "$1"; owrt_apply ;;
        linux:iptables)
            for fu_c in INPUT FORWARD; do ipt "$1" -D "$fu_c" -s "$1" -j ACCEPT 2>/dev/null; done
            for fu_c in FORWARD OUTPUT; do ipt "$1" -D "$fu_c" -d "$1" -j ACCEPT 2>/dev/null; done ;;
        linux:nft)
            nft_bases | while read -r fu_f fu_t fu_c fu_h; do
                nft -a list chain "$fu_f" "$fu_t" "$fu_c" 2>/dev/null | awk -v a="$1" '/gate30-protect/ {for (i = 1; i < NF; i++) if ($i == a) {print $NF; break}}' | while read -r fu_n; do nft delete rule "$fu_f" "$fu_t" "$fu_c" handle "$fu_n"; done
            done ;;
    esac
    return 0
}
fw_block() {   # fw_block ADDRESS : 0 = blocked now, 1 = failed, 2 = no way this script trusts on this router
    case "$PLAT:$FWK" in
        openwrt:*)
            owrt_rule "gate30-block-in-$1" DROP "src_ip=$1" && owrt_rule "gate30-block-fwd-$1" DROP "dest=*" "src_ip=$1" && owrt_rule "gate30-block-to-$1" DROP "dest=*" "dest_ip=$1" && owrt_apply || return 1
            have conntrack && { conntrack -D -s "$1" >/dev/null 2>&1; conntrack -D -d "$1" >/dev/null 2>&1; }
            return 0 ;;
        vyos:*)
            case "$1" in */*) fb_a=$1 ;; *:*) fb_a="$1/128" ;; *) fb_a="$1/32" ;; esac
            case "$1" in *:*) say "set protocols static route6 $fb_a blackhole" ;; *) say "set protocols static route $fb_a blackhole" ;; esac > "$VAULT/.vc.$$"
            vrun "$VAULT/.vc.$$"; rm -f "$VAULT/.vc.$$"
            # the kernel's own route table is the proof that the commit took
            ip route show type blackhole 2>/dev/null | grep -qF "${1%/*}" && return 0
            ip -6 route show type blackhole 2>/dev/null | grep -qF "${1%/*}" && return 0
            return 1 ;;
        *:pf)
            PF_ADD=$1; pf_sync; fb_r=$?; PF_ADD=''; PF_HOW=anchor
            if [ "$fb_r" = 2 ]; then
                # no place for the anchor on this router: fall back to a table its own rules already block
                fb_t=$(pf_table) || return 2
                pfctl -t "$fb_t" -T add "$1" >/dev/null 2>&1 || return 1
                PF_HOW=$fb_t; fb_r=0
            fi
            [ "$fb_r" = 0 ] || return 1
            pfctl -k "$1" >/dev/null 2>&1; pfctl -k 0.0.0.0/0 -k "$1" >/dev/null 2>&1
            return 0 ;;
        linux:iptables)
            ipt "$1" -I INPUT 1 -s "$1" -j DROP && ipt "$1" -I FORWARD 1 -s "$1" -j DROP && ipt "$1" -I FORWARD 1 -d "$1" -j DROP && ipt "$1" -I OUTPUT 1 -d "$1" -j DROP || return 1
            have conntrack && { conntrack -D -s "$1" >/dev/null 2>&1; conntrack -D -d "$1" >/dev/null 2>&1; }
            return 0 ;;
        linux:nft)
            nft_set_up || return 1
            case "$1" in *:*) nft add element inet gate30 bad6 "{ $1 }" ;; *) nft add element inet gate30 bad4 "{ $1 }" ;; esac ;;
        *) return 2 ;;
    esac
}
fw_unblock() {
    case "$PLAT:$FWK" in
        openwrt:*) owrt_drop_rules "$1"; owrt_apply; return 0 ;;
        vyos:*)
            case "$1" in */*) fb_a=$1 ;; *:*) fb_a="$1/128" ;; *) fb_a="$1/32" ;; esac
            case "$1" in *:*) say "delete protocols static route6 $fb_a blackhole" ;; *) say "delete protocols static route $fb_a blackhole" ;; esac > "$VAULT/.vc.$$"
            vrun "$VAULT/.vc.$$"; rm -f "$VAULT/.vc.$$"
            ip route show type blackhole 2>/dev/null | grep -qF "${1%/*}" && return 1
            ip -6 route show type blackhole 2>/dev/null | grep -qF "${1%/*}" && return 1
            return 0 ;;
        *:pf) for fb_t in gate30_bad snort2c virusprot sshguard sshlockout; do pfctl -t "$fb_t" -T delete "$1" >/dev/null 2>&1; done
              pf_hooked && { PF_DROP=$1; pf_sync >/dev/null 2>&1; PF_DROP=''; }
              return 0 ;;
        linux:iptables)
            ipt "$1" -D INPUT -s "$1" -j DROP 2>/dev/null; ipt "$1" -D FORWARD -s "$1" -j DROP 2>/dev/null
            ipt "$1" -D FORWARD -d "$1" -j DROP 2>/dev/null; ipt "$1" -D OUTPUT -d "$1" -j DROP 2>/dev/null; return 0 ;;
        linux:nft) case "$1" in *:*) nft delete element inet gate30 bad6 "{ $1 }" 2>/dev/null ;; *) nft delete element inet gate30 bad4 "{ $1 }" 2>/dev/null ;; esac; return 0 ;;
        *) return 2 ;;
    esac
}
by_hand_fw() {   # what to type when the script will not change this router's rules itself
    case "$PLAT:$FWK" in
        pfsense:*|opnsense:*) say "  On $PNAME rules are made in its web page: Firewall > Rules > WAN > Add (the arrow that adds at the TOP)."
            say "  $1: Action Pass or Block, Source = Single host = $2. Save, then Apply Changes." ;;
        vyos:*) say "  On $PNAME rules live in its configuration, and the commands differ between versions."
            say "  See them with:  show configuration commands | match firewall     then add a rule ABOVE the others for $2." ;;
        *:pf) say "  Add near the top of /etc/pf.conf, after any scrub and nat lines:"
            say "      table <gate30_bad> persist"
            say "      block drop quick from <gate30_bad>"
            say "      block drop quick to <gate30_bad>"
            say "  (for the scoring engine instead:  pass quick from $2   and   pass quick to $2 )"
            say "  Test, then load:   pfctl -nf /etc/pf.conf   then   pfctl -f /etc/pf.conf   . After that this menu choice works." ;;
        *:ipfw) say "  By hand:   ipfw add 100 deny ip from $2 to any   and   ipfw add 100 deny ip from any to $2   (allow: the same with allow)" ;;
        *) say "  No firewall this script knows is running here, so there is nothing to add a rule to." ;;
    esac
}
keep_note() {
    case "$PLAT:$FWK" in
        linux:iptables) say "  This is live now. It is GONE after a reboot unless the rules are saved the way this box saves them:"
            if [ -x /etc/init.d/iptables ] && have rc-service; then say "      rc-service iptables save"
            elif have netfilter-persistent; then say "      netfilter-persistent save"
            else say "      iptables-save > the file this box loads at boot (look in /etc/iptables or /etc/sysconfig)"; fi ;;
        linux:nft) say "  This is live now, in a table of its own (inet gate30). It is gone after a reboot." ;;
        openwrt:*) say "  It is in the router's own settings (uci), so it survives a reboot." ;;
        vyos:*) say "  It is committed, so it works now. It survives a reboot only after:  configure ; save ; exit" ;;
        *:pf) say "  It is in memory. It survives a rule reload, but not a reboot: after a reboot, run menu 2 and this choice again." ;;
    esac
}
do_protect() {
    need_root || return 1
    say "== Protect an address or a whole network: the scoring engine, the black team box, your own jump box"
    say "   A protected address is never blocked by this script, and is allowed first where the script can add the rule."
    say "   A scoring engine can change its address inside its network. If the packet gives a network, protect"
    say "   the network, typed like 10.120.0.0/24. Nothing inside a protected network can be blocked."
    [ -s "$PROT" ] && say "   Protected now: $(tr '\n' ' ' < "$PROT")"
    dp_l=$*
    if [ -z "$dp_l" ]; then ask "Address or network to protect, from the packet (Enter cancels):"; dp_l=$ANS; fi
    for dp_a in $(printf '%s' "$dp_l" | tr ',' ' '); do
        valid_addr "$dp_a" || { say "  \"$dp_a\" is not an address."; continue; }
        grep -qxF "$dp_a" "$PROT" 2>/dev/null || say "$dp_a" >> "$PROT"
        if grep -qxF "$dp_a" "$BLOCKS" 2>/dev/null; then fw_unblock "$dp_a"; grep -vxF "$dp_a" "$BLOCKS" > "$BLOCKS.n"; mv "$BLOCKS.n" "$BLOCKS"; say "  $dp_a was blocked by this script: that block is removed."; fi
        fw_allow "$dp_a"; dp_r=$?
        case "$dp_r" in
            0) say "  $dp_a: on the list, and an allow rule for it is now FIRST (to the router, and through it both ways)."; keep_note ;;
            3) say "  $dp_a: on the list, so this script will never block it."
               say "  This box's nftables has no input or forward chain, so nothing is filtered and there is no rule to put an allow in front of." ;;
            2) say "  $dp_a: on the list, so this script will never block it."
               say "  The script does not add the allow rule on this router. Add it yourself, FIRST in the list:"; by_hand_fw Allow "$dp_a" ;;
            *) say "  $dp_a: on the list, but the allow rule could NOT be added. Check the firewall (menu 5)." ;;
        esac
        if lock_on && lock_live; then
            if lock_apply >/dev/null 2>&1; then say "  The lockdown is on: it lets $dp_a through as well, from now."; else say "  [!] The lockdown is on and could not be updated. Menu 15, choice 2 puts it in force again with the new list."; fi
        fi
        note "protected $dp_a (result $dp_r)"
    done
}
do_block() {
    need_root || return 1
    say "== Block an address: to the router, through it, and back out to it"
    [ -s "$PROT" ] || say "   [!] No protected addresses yet. Do menu 7 for the scoring engine FIRST, so it can never be blocked by mistake."
    db_l=$*
    if [ -z "$db_l" ]; then ask "Address to block (Enter cancels):"; db_l=$ANS; fi
    for db_a in $(printf '%s' "$db_l" | tr ',' ' '); do
        may_block "$db_a" || continue
        if [ -t 0 ]; then yes_ask "  Block $db_a on $HOST? Everything behind this router loses that address too." || { say "  Nothing changed."; continue; }; fi
        fw_block "$db_a"; db_r=$?
        case "$db_r" in
            0) grep -qxF "$db_a" "$BLOCKS" 2>/dev/null || say "$db_a" >> "$BLOCKS"
               say "  Blocked: $db_a.   Undo: menu 9, or  sh gate30.sh unblock $db_a"
               case "$PLAT" in vyos) say "  How: a blackhole route. The router throws away everything sent TO that address, so nothing it starts gets an answer." ;; esac
               if [ "$FWK" = pf ] && [ "$PF_HOW" = anchor ]; then say "  How: a rule in this script's own pf anchor drops everything from it and to it. Its open connections were cut."
               elif [ "$FWK" = pf ]; then say "  How: added to the pf table $PF_HOW, which this router's rules already block. That stops what the address STARTS."
                    say "  [!] It does NOT stop a box of yours from calling that address. For that, add by hand:  block drop quick from any to $db_a"; fi
               keep_note; note "BLOCKED $db_a" ;;
            2) say "  The script will not change this router's rules by itself:"; by_hand_fw Block "$db_a" ;;
            *) say "  It could NOT be blocked. Read the error above, and check the firewall (menu 5)." ;;
        esac
    done
}
do_unblock() {
    need_root || return 1
    du_l=$*
    if [ -z "$du_l" ]; then
        [ -s "$BLOCKS" ] || { say "This script has not blocked anything on $HOST."; return 0; }
        say "== Blocked by this script:"; awk '{print "   " NR "  " $0}' "$BLOCKS"
        ask "Number or address to unblock (Enter cancels):"
        case "$ANS" in '') return 0 ;; *[!0-9]*) du_l=$ANS ;; *) du_l=$(line_n "$ANS" < "$BLOCKS" 2>/dev/null); [ -n "$du_l" ] || { say "  There is no number $ANS."; return 0; } ;; esac
    fi
    for du_a in $du_l; do
        valid_addr "$du_a" || { say "  \"$du_a\" is not an address."; continue; }
        fw_unblock "$du_a"; du_r=$?
        if [ "$du_r" = 1 ]; then say "  $du_a could NOT be unblocked (or it was not blocked). Check the firewall (menu 5)."; continue; fi
        grep -vxF "$du_a" "$BLOCKS" > "$BLOCKS.n" 2>/dev/null; mv "$BLOCKS.n" "$BLOCKS"
        if [ "$du_r" = 2 ]; then say "  $du_a: taken off this script's list. This router's rules are changed by hand (menu 5 shows them)."
        else say "  Unblocked: $du_a"; fi
        note "unblocked $du_a"
    done
}

# ---------------------------------------------------------------- 10 logs, most important first
logsrc() {   # the general log, oldest first
    if have journalctl && journalctl -n 1 >/dev/null 2>&1; then journalctl --no-pager -n 5000 2>/dev/null | grep -v '^-- '
    elif have logread && logread >/dev/null 2>&1; then logread 2>/dev/null
    else cat /var/log/messages /var/log/syslog /var/log/system.log 2>/dev/null | tail -n 5000; fi
}
authsrc() {
    for au_f in /var/log/auth.log /var/log/secure /var/log/authlog /var/log/security; do [ -s "$au_f" ] && { tail -n 3000 "$au_f"; return 0; }; done
    logsrc
}
newest() { ls -t $1 2>/dev/null | head -1; }
# lg LABEL WHAT-IT-TELLS-YOU COMMAND : the command runs now; the log is listed only when it has lines
lg() {
    LG_N=$((LG_N + 1))
    eval "$3" > "$VAULT/.lg.$$.$LG_N" 2>/dev/null
    if [ -s "$VAULT/.lg.$$.$LG_N" ]; then printf '%s\t%s\t%s\n' "$LG_N" "$1" "$2" >> "$VAULT/.lg.$$.idx"; else rm -f "$VAULT/.lg.$$.$LG_N"; fi
}
do_logs() {
    need_root || return 1
    LG_N=0; : > "$VAULT/.lg.$$.idx"
    say "== Logs on $HOST, the most important first. Reading them..."
    lg "LOGINS: who got in and who failed" "a guessed password or a stolen key shows here first. Accepted = they are in." \
       "authsrc | grep -E 'sshd|dropbear|login|su\\[|su:|sudo|Accepted|Failed|authentication|webConfigurator|Successful login' | tail -n 60"
    lg "WHO TRIED THE MOST: failed logins counted by address" "one address with a big number is guessing passwords: a candidate for menu 8" \
       "authsrc | grep -E 'Failed|Invalid user|authentication failure|Bad password|Exit before auth|authentication error' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 15"
    case "$PLAT" in
        vyos) lg "CONFIGURATION CHANGES: every commit, who made it and when" "a commit you did not make is someone else changing the router" "vop show system commit | head -n 40" ;;
        pfsense|opnsense)
            lg "CONFIGURATION CHANGES: each save by the web page, newest first" "each file is one change. A time you do not know is someone else in the web page" "ls -lt /conf/backup 2>/dev/null | head -n 20"
            lg "ADMIN ACTIONS: the audit and system log" "logins to the web page and what was changed" "{ cat \"\$(newest '/var/log/audit/*.log')\" 2>/dev/null; grep -E 'config|webConfigurator|php-fpm|configd' /var/log/system.log \"\$(newest '/var/log/system/*.log')\" 2>/dev/null; } | tail -n 50" ;;
        openwrt) lg "SETTINGS FILES: last changed first" "OpenWrt keeps no change log, so the file times are the record" "ls -lt /etc/config | head -n 15" ;;
        *) lg "SETTINGS FILES in /etc: last changed first" "a file changed during the game that we did not touch" "ls -lt /etc | head -n 20" ;;
    esac
    case "$PLAT:$FWK" in
        pfsense:*) lg "FIREWALL: what it blocked and passed" "the newest lines of the filter log: who is knocking, on which port" "tail -n 50 /var/log/filter.log" ;;
        opnsense:*) lg "FIREWALL: what it blocked and passed" "the newest lines of the filter log: who is knocking, on which port" "tail -n 50 \"\$(newest '/var/log/filter/*.log')\"" ;;
        bsd:pf) lg "FIREWALL: packets the rules logged" "who is knocking, on which port (only rules with the word log write here)" "tcpdump -n -e -r /var/log/pflog 2>/dev/null | tail -n 50" ;;
        *) lg "FIREWALL: what it dropped or logged" "who is knocking, on which port (only when the rules log)" "logsrc | grep -E 'IN=.*OUT=|DROP|REJECT|reject|drop' | tail -n 50" ;;
    esac
    lg "VPN: who connected from outside" "a VPN login is a way straight into the inside network" \
       "{ logsrc | grep -iE 'openvpn|wireguard|charon|ipsec|strongswan|l2tp|pptp'; cat /var/log/openvpn.log /var/log/ipsec.log 2>/dev/null; } | tail -n 40"
    lg "DHCP and DNS: which machines asked for an address or a name" "a machine you do not know that got an address is on your network" \
       "{ logsrc | grep -iE 'dhcp|dnsmasq|named|unbound|kea'; cat /var/log/dhcpd.log /var/log/resolver.log 2>/dev/null; } | tail -n 40"
    lg "ADMIN WEB PAGE: requests and errors" "someone poking at the router's own web page" \
       "{ logsrc | grep -iE 'uhttpd|nginx|lighttpd|luci|httpd'; cat /var/log/nginx.log /var/log/nginx/error.log /var/log/lighttpd/error.log 2>/dev/null; } | tail -n 40"
    lg "LINKS AND ROUTING: links up or down, gateways, daemons" "explains an outage that is not an attack" \
       "{ logsrc | grep -iE 'link is|carrier|netifd|link (up|down)|ospf|bgp|zebra|frr|gateway'; cat /var/log/gateways.log 2>/dev/null; } | tail -n 40"
    lg "SYSTEM: the newest lines of the main log" "everything else, newest last" "logsrc | tail -n 60"
    lg "KERNEL: the newest kernel messages" "hardware and driver trouble" "dmesg 2>/dev/null | tail -n 40"
    lg "THIS SCRIPT: what we changed and when" "our own notes, for the report" "cat \"$NOTES\""
    if [ ! -s "$VAULT/.lg.$$.idx" ]; then say "No log with anything in it was found on this router."; rm -f "$VAULT"/.lg.$$.*; return 0; fi
    while :; do
        say ""
        dl_i=0; dl_two=1; dl_rows=$(stty size 2>/dev/null < /dev/tty); dl_rows=${dl_rows%% *}
        case "$dl_rows" in ''|*[!0-9]*|0) dl_rows=24 ;; esac
        [ $(( $(grep -c . "$VAULT/.lg.$$.idx") * 2 + 5 )) -gt "$dl_rows" ] && dl_two=''
        while IFS='	' read -r dl_n dl_l dl_w; do dl_i=$((dl_i + 1)); say "  $dl_i  $dl_l   ($(wc -l < "$VAULT/.lg.$$.$dl_n" | tr -d ' ') lines)"; [ -n "$dl_two" ] && say "       $dl_w"; done < "$VAULT/.lg.$$.idx"
        [ -n "$dl_two" ] || say "  (a long list: what each log tells you is shown when you open it)"
        if [ ! -t 0 ]; then dl_c=A; else ask "Number to read one, A for all of them in this order, Enter to go back:"; dl_c=$ANS; fi
        case "$dl_c" in
            '') break ;;
            a|A) : > "$VAULT/.lg.$$.all"
                 while IFS='	' read -r dl_n dl_l dl_w; do { say "=================== $dl_l"; say "   $dl_w"; cat "$VAULT/.lg.$$.$dl_n"; say ""; } >> "$VAULT/.lg.$$.all"; done < "$VAULT/.lg.$$.idx"
                 page "$VAULT/.lg.$$.all"; [ -t 0 ] || break ;;
            *[!0-9]*) say "  Type one of the numbers." ;;
            *) dl_r=$(line_n "$dl_c" < "$VAULT/.lg.$$.idx" 2>/dev/null); dl_n=${dl_r%%	*}
               if [ -n "$dl_n" ] && [ -f "$VAULT/.lg.$$.$dl_n" ]; then say "=================== $(printf '%s' "$dl_r" | cut -f2)"; say "   $(printf '%s' "$dl_r" | cut -f3)"; page "$VAULT/.lg.$$.$dl_n"; else say "  There is no number $dl_c."; fi ;;
        esac
    done
    rm -f "$VAULT"/.lg.$$.*
}

# ---------------------------------------------------------------- 11 put the saved configuration back
do_restore() {
    need_root || return 1
    dr_l=$(ls -d "$VAULT"/snap-* 2>/dev/null)
    [ -n "$dr_l" ] || { say "Nothing saved yet (menu 2 saves)."; return 1; }
    say "== Saved copies on $HOST (the first one is the start of the game):"
    printf '%s\n' "$dr_l" | awk '{print "   " NR "  " $0}'
    ask "Number of the copy to use (Enter cancels):"
    case "$ANS" in ''|*[!0-9]*) return 0 ;; esac
    dr_s=$(printf '%s\n' "$dr_l" | line_n "$ANS" 2>/dev/null); [ -d "$dr_s" ] || { say "  There is no number $ANS."; return 0; }
    say "  In it: $(ls "$dr_s" | tr '\n' ' ')"
    say "  Before anything is put back, the router as it is NOW is saved too, so this can be undone."
    case "$PLAT:$FWK" in
        linux:iptables)
            [ -s "$dr_s/iptables.save" ] || { say "  That copy holds no firewall."; return 0; }
            yes_ask "  CHANGES: replace the WHOLE running firewall with the saved one? Blocks and allows added since then are gone." || return 0
            do_backup >/dev/null 2>&1
            if iptables-restore < "$dr_s/iptables.save"; then say "  The saved firewall is back."; : > "$BLOCKS"; note "restored the firewall from $dr_s"; else say "  It could NOT be loaded. The firewall is as it was."; fi ;;
        linux:nft)
            [ -s "$dr_s/nft.ruleset" ] || { say "  That copy holds no firewall."; return 0; }
            yes_ask "  CHANGES: replace the WHOLE running rule set with the saved one? Blocks and allows added since then are gone." || return 0
            do_backup >/dev/null 2>&1
            if { say "flush ruleset"; cat "$dr_s/nft.ruleset"; } | nft -f -; then say "  The saved rule set is back."; : > "$BLOCKS"; note "restored the rule set from $dr_s"; else say "  It could NOT be loaded. The rules are as they were."; fi ;;
        openwrt:*)
            [ -s "$dr_s/openwrt-backup.tar.gz" ] || { say "  That copy holds no OpenWrt backup."; return 0; }
            yes_ask "  CHANGES: put ALL saved settings back (sysupgrade -r)? Everything set since then is replaced." || return 0
            do_backup >/dev/null 2>&1
            if sysupgrade -r "$dr_s/openwrt-backup.tar.gz"; then say "  The settings are back on disk. They take effect after:  reboot   (or: /etc/init.d/network restart ; /etc/init.d/firewall restart)"; note "restored settings from $dr_s"; else say "  It could NOT be put back."; fi ;;
        pfsense:*|opnsense:*)
            [ -s "$dr_s/config.xml" ] || { say "  That copy holds no config.xml."; return 0; }
            yes_ask "  CHANGES: put the saved /conf/config.xml back and reload everything? Connections drop for a moment." || return 0
            do_backup >/dev/null 2>&1
            cp -p "$dr_s/config.xml" /conf/config.xml && rm -f /tmp/config.cache
            if [ -x /etc/rc.reload_all ]; then /etc/rc.reload_all >/dev/null 2>&1; elif [ -x /usr/local/etc/rc.reload_all ]; then /usr/local/etc/rc.reload_all >/dev/null 2>&1; fi
            say "  The saved configuration is back and was reloaded."; note "restored config.xml from $dr_s" ;;
        vyos:*)
            [ -s "$dr_s/config.boot" ] || { say "  That copy holds no config.boot."; return 0; }
            yes_ask "  CHANGES: load the saved configuration and commit it? Everything set since then is replaced." || return 0
            do_backup >/dev/null 2>&1
            say "load $dr_s/config.boot" > "$VAULT/.vc.$$"
            if vrun "$VAULT/.vc.$$"; then say "  The saved configuration is running. To keep it after a reboot:  configure ; save ; exit"; note "loaded config from $dr_s"; else say "  It could NOT be loaded. Read the error above."; fi
            rm -f "$VAULT/.vc.$$" ;;
        *)
            say "  On this router put files back by hand. One file out of the saved /etc:"
            say "      tar xzf $dr_s/etc.tgz -C / etc/<path of the file>"
            [ "$FWK" = pf ] && say "  Then test and load the rules:   pfctl -nf /etc/pf.conf   then   pfctl -f /etc/pf.conf" ;;
    esac
}

# ---------------------------------------------------------------- 12 cheat sheet for THIS router, and a shell
do_shell() {   # do_shell [COMMAND] : with COMMAND, it is put on the Up arrow, ready to change and run
    if [ ! -t 0 ]; then say "This needs a keyboard and a screen."; return 1; fi
    say "== A plain shell on $HOST.   To come BACK, type:  exit"
    ds_sh=/bin/sh; ds_k=sh
    if [ "$PLAT" = vyos ] && [ -x /bin/vbash ]; then ds_sh=/bin/vbash; ds_k=bash; elif have bash; then ds_sh=$(command -v bash); ds_k=bash; fi
    ds_h="$VAULT/.hist.$$"; ds_rc="$VAULT/.rc.$$"
    if [ -n "$1" ]; then
        printf '%s\n' "$1" > "$ds_h"
        say "  The command:   $1"
        say "  It is ready: press the UP ARROW and it appears. Change any <part>, then press Enter."
        say "  (If the Up arrow does nothing on this router, type it as shown above.)"
    fi
    if [ "$ds_k" = bash ]; then
        { say "PS1='[gate30 shell: type exit to go back] \\w # '"; [ -n "$1" ] && say "history -s -- \"\$(cat '$ds_h')\""; } > "$ds_rc"
        "$ds_sh" --noprofile --rcfile "$ds_rc" -i
    elif [ -n "$1" ]; then HISTFILE="$ds_h" PS1='[gate30 shell: type exit to go back] # ' "$ds_sh" -i
    else PS1='[gate30 shell: type exit to go back] # ' "$ds_sh" -i; fi
    rm -f "$ds_h" "$ds_rc"
}
# cl TOPIC WHERE COMMAND NOTE : listed when WHERE names this device, its firewall, a tool it has (t:NAME), or any
cl() {
    [ "$1" = "$CL_T" ] || return 0
    cl_ok=''
    for cl_w in $(printf '%s' "$2" | tr '|' ' '); do
        case "$cl_w" in any) cl_ok=1 ;; t:*) have "${cl_w#t:}" && cl_ok=1 ;; *) { [ "$cl_w" = "$PLAT" ] || [ "$cl_w" = "$FWK" ]; } && cl_ok=1 ;; esac
    done
    [ -n "$cl_ok" ] && printf '%s\t%s\n' "$3" "$4" >> "$CL_F"
    return 0
}
cheat_fill() {
    CL_T=$1; : > "$CL_F"
    cl 1 linux\|openwrt\|bsd\|pfsense\|opnsense "uname -a" "what this device runs"
    cl 1 openwrt "ubus call system board" "model, version and kernel"
    cl 1 pfsense "cat /etc/version" "the pfSense version"
    cl 1 opnsense "opnsense-version" "the OPNsense version"
    cl 1 vyos "show version" "version, uptime and hardware (the router's own prompt)"
    cl 1 any "uptime" "how long it has been up, and how busy it is"
    cl 1 any "who" "who is logged in on the console and by SSH"
    cl 1 vyos "show users" "who is logged in"
    cl 1 t:ss "ss -tulnp" "every port the router listens on, and the program behind it"
    cl 1 t:sockstat "sockstat -46l" "every port the router listens on, and the program behind it"
    cl 1 any "ps aux | head -40" "what is running"
    cl 1 any "sh gate30.sh where" "this script: the same in one screen"
    cl 2 linux\|openwrt\|bsd\|opnsense\|pfsense "awk -F: '\$3 == 0' /etc/passwd" "accounts with root power (root only; toor too on BSD)"
    cl 2 linux\|openwrt\|bsd "passwd <name>" "new password for an account, typed hidden"
    cl 2 pfsense "pfSsh.php playback changepassword" "pfSense's own tool: new password for a web page user"
    cl 2 opnsense "opnsense-shell password" "OPNsense's own tool: new root password"
    cl 2 vyos "show configuration commands | match login" "the users in the configuration"
    cl 2 vyos "set system login user <name> authentication plaintext-password '<new password>'" "new password (type configure first; then commit, save, exit)"
    cl 2 vyos "delete system login user <name>" "remove a user (configure first; then commit)"
    cl 2 linux\|bsd\|pfsense\|opnsense\|vyos "cat /root/.ssh/authorized_keys" "keys that log in as root with no password"
    cl 2 openwrt "cat /etc/dropbear/authorized_keys" "keys that log in as root with no password"
    cl 2 openwrt "uci show dropbear" "SSH settings: port, which side it listens on, passwords allowed or not"
    cl 2 t:last "last | head -20" "the last logins"
    cl 3 iptables "iptables -S" "every rule, in order"
    cl 3 iptables "iptables -L -n -v --line-numbers" "rules with numbers and packet counts"
    cl 3 iptables "iptables -t nat -S" "port forwards and address rewrites"
    cl 3 iptables "iptables-save > /root/fw.before" "save a copy BEFORE changing anything"
    cl 3 iptables "iptables -I INPUT 1 -s <scoring address> -j ACCEPT ; iptables -I FORWARD 1 -s <scoring address> -j ACCEPT" "allow the scoring engine first, to the router and through it"
    cl 3 iptables "iptables -I FORWARD 1 -s <bad address> -j DROP" "block one address from reaching the boxes behind"
    cl 3 iptables "iptables -D FORWARD <number>" "delete one rule by its number"
    cl 3 iptables "iptables -t nat -D PREROUTING <number>" "delete one port forward by its number"
    cl 3 iptables "iptables-restore < /root/fw.before" "put the saved rules back"
    cl 3 nft "nft list ruleset" "every rule"
    cl 3 nft "nft -a list ruleset" "every rule with its handle number (needed to delete one)"
    cl 3 nft "nft list ruleset > /root/nft.before" "save a copy BEFORE changing anything"
    cl 3 nft "nft insert rule <family> <table> <chain> ip saddr <scoring address> accept" "allow the scoring engine first (names as nft list ruleset shows them)"
    cl 3 nft "nft delete rule <family> <table> <chain> handle <number>" "delete one rule"
    cl 3 openwrt "uci show firewall" "zones, rules and port forwards"
    cl 3 openwrt "uci show firewall | grep redirect" "port forwards only"
    cl 3 openwrt "uci changes" "settings changed but not saved yet"
    cl 3 openwrt "uci delete firewall.@redirect[<number>] ; uci commit firewall ; /etc/init.d/firewall reload" "remove one port forward (numbers start at 0)"
    cl 3 openwrt "/etc/init.d/firewall reload" "apply the firewall settings"
    cl 3 pf "pfctl -sr" "the rules, in order"
    cl 3 pf "pfctl -sn" "port forwards and address rewrites"
    cl 3 pf "pfctl -si" "is the firewall on, and its counters"
    cl 3 pf "pfctl -ss | head -40" "connections open right now"
    cl 3 pf "pfctl -sT" "tables (lists of addresses the rules use)"
    cl 3 pf "pfctl -t <table> -T show" "the addresses in one table"
    cl 3 pf "pfctl -k <bad address>" "cut every open connection from one address"
    cl 3 pfsense "easyrule block wan <bad address>" "pfSense's own tool: block an address coming in on WAN, kept after a reboot"
    cl 3 pfsense "easyrule showblock wan" "what easyrule blocks"
    cl 3 pfsense "easyrule unblock wan <bad address>" "undo one block"
    cl 3 bsd "pfctl -nf /etc/pf.conf" "TEST the rule file for mistakes (loads nothing)"
    cl 3 nft "nft list table inet gate30lock" "this script's lockdown, as it sits in the kernel (menu 15)"
    cl 3 nft "nft delete table inet gate30lock" "take the lockdown out by hand, at once"
    cl 3 iptables "iptables -S | grep GATE30" "this script's lockdown rules (menu 15)"
    cl 3 "opnsense|bsd" "pfctl -a gate30 -sr" "this script's own rules: protected, blocked, lockdown"
    cl 3 "opnsense|bsd" "pfctl -a gate30 -F rules" "take this script's rules out by hand, at once"
    cl 3 pfsense "pfctl -a userrules/gate30 -sr" "this script's own rules: protected, blocked, lockdown"
    cl 3 pfsense "pfctl -a userrules/gate30 -F rules" "take this script's rules out by hand, at once"
    cl 4 t:conntrack "conntrack -L | grep <address>" "open connections of one address"
    cl 4 t:conntrack "conntrack -D -s <address>" "end the connections one address started"
    cl 4 pf "pfctl -ss | grep <address>" "open connections of one address"
    cl 3 bsd "pfctl -f /etc/pf.conf" "load the rule file"
    cl 3 vyos "show firewall" "the firewall rules and their counters"
    cl 3 vyos "show nat destination rules" "port forwards from outside to inside"
    cl 3 vyos "show configuration commands | match 'firewall|nat'" "the same as the commands that made them"
    cl 3 vyos "compare" "in configure mode: what you changed but did not commit yet"
    cl 3 vyos "commit-confirm 5" "in configure mode: commit, and undo by itself in 5 minutes unless you type confirm. Use it for risky changes"
    cl 3 any "sh gate30.sh block <bad address>" "this script: block it the way this router does it"
    cl 4 t:ip "ip -br a" "interfaces and addresses"
    cl 4 t:ip "ip route" "routes (default is the way out)"
    cl 4 t:ip "ip neigh" "machines seen on the local networks"
    cl 4 bsd\|pfsense\|opnsense "ifconfig" "interfaces and addresses"
    cl 4 bsd\|pfsense\|opnsense "netstat -rn" "routes (default is the way out)"
    cl 4 bsd\|pfsense\|opnsense "arp -a" "machines seen on the local networks"
    cl 4 linux\|openwrt\|vyos "sysctl net.ipv4.ip_forward" "1 = it passes traffic between its networks. 0 = it does not, and everything behind it is cut off"
    cl 4 bsd\|pfsense\|opnsense "sysctl net.inet.ip.forwarding" "1 = it passes traffic between its networks"
    cl 4 openwrt "uci show network" "interfaces as the router is set up"
    cl 4 openwrt "cat /tmp/dhcp.leases" "machines that got an address from this router"
    cl 4 vyos "show interfaces" "interfaces, addresses and state"
    cl 4 vyos "show ip route" "routes"
    cl 4 vyos "show dhcp server leases" "machines that got an address from this router"
    cl 4 any "cat /etc/resolv.conf" "the name servers the router itself asks"
    cl 4 t:tcpdump "tcpdump -ni <interface> host <address> -c 30" "watch 30 packets to or from one address"
    cl 4 any "ping -c 3 <address>" "is a machine reachable from the router?"
    cl 5 any "sh gate30.sh logs" "this script: the important logs, most important first, each one named"
    cl 5 t:journalctl "journalctl -f" "watch the log live (Ctrl+C stops)"
    cl 5 openwrt "logread | tail -n 50" "the newest log lines (OpenWrt keeps its log in memory)"
    cl 5 openwrt "logread -f" "watch the log live (Ctrl+C stops)"
    cl 5 pfsense "tail -n 50 /var/log/system.log" "logins, configuration changes, services"
    cl 5 pfsense "tail -f /var/log/filter.log" "watch what the firewall blocks and passes, live"
    cl 5 opnsense "ls /var/log/audit /var/log/system /var/log/filter" "the log files: audit = who changed what, filter = the firewall"
    cl 5 bsd "tail -n 50 /var/log/auth.log" "logins"
    cl 5 bsd "tcpdump -n -e -i pflog0" "watch what the firewall logs, live (Ctrl+C stops)"
    cl 5 vyos "show system commit" "every configuration change: who and when"
    cl 5 vyos "show log tail 50" "the newest log lines"
    cl 5 vyos "monitor log" "watch the log live (Ctrl+C stops)"
    cl 6 openwrt "sysupgrade -b /tmp/saved.tar.gz" "save every setting in one file (then copy it off: /tmp is lost at reboot)"
    cl 6 openwrt "sysupgrade -r /tmp/saved.tar.gz" "put the settings back (then reboot)"
    cl 6 pfsense\|opnsense "cp /conf/config.xml /root/config.before.xml" "save the whole configuration"
    cl 6 pfsense\|opnsense "ls -lt /conf/backup | head" "the copies the router made by itself at every change"
    cl 6 vyos "save /config/config.before" "in configure mode: save the configuration under another name"
    cl 6 vyos "load /config/config.before" "in configure mode: load it again (then commit)"
    cl 6 linux "tar czf /root/etc.before.tgz /etc" "one archive of every configuration file"
    cl 6 bsd "cp /etc/pf.conf /root/pf.conf.before" "save the rule file"
    cl 6 t:scp "scp -r $VAULT <name>@<another box of ours>:" "copy everything this script saved OFF the router"
    cl 6 any "sh gate30.sh backup" "this script: save it all the right way for this router"
    return 0
}
cheat_lockout() {
    cat <<'EOT'
== LOCKED OUT of a router: get back in at its console
Every way below needs the console (the hypervisor's screen, or a serial cable), and restarts the router.
Everything behind it is cut off while it restarts. Tell your lead first.

Linux router      At the boot menu press e, find the line that starts with linux, add   init=/bin/sh   at its end,
                  boot with Ctrl+X. Then:   mount -o remount,rw /   ;   passwd   ;   sync   ;   reboot -f
OpenWrt           Restart it. When the console says to press f and Enter for failsafe mode, do that.
                  Then:   mount_root   ;   passwd   ;   reboot -f
pfSense           The console menu has "Reset webConfigurator password". It sets the web page admin back to the
                  FACTORY password, which everyone knows. Log in and change it in the same minute.
OPNsense          At the boot menu choose single user mode. Then:   /sbin/mount -o rw /   ;   opnsense-shell password
FreeBSD, OpenBSD  Boot single user (FreeBSD: choice 2 in the boot menu; OpenBSD: boot -s).
                  Then:   mount -u /   ;   mount -a   ;   passwd   ;   reboot
VyOS              In the boot menu pick the entry for a lost password (password reset). It asks for a new one.
Cisco IOS         Restart and send Break in the first 60 seconds to reach rommon. Then:   confreg 0x2142   ;   reset
                  It boots with an empty configuration. Then:   enable   ;   copy startup-config running-config
                  set a new secret, then:   config-register 0x2102   ;   write memory
Junos             Restart, press Space at the boot prompt, then:   boot -s   and answer   recovery   . Set a new
                  root password in configuration mode and commit.
MikroTik, FortiGate, Palo Alto: there is no way in without the password. Only a factory reset, which wipes the
                  configuration. That is what your saved copy (menu 2, or a collect over SSH) is for.
EOT
}
do_cheat() {
    if [ ! -t 0 ]; then say "The cheat sheet needs a keyboard: sh gate30.sh cheat"; return 0; fi
    CL_F="$VAULT/.cl.$$"
    while :; do
        say ""
        say "== Cheat sheet for $HOST ($PNAME, firewall: $FWK)"
        say "   Only commands this router has are listed."
        say "   1  Look around: what it is, who is on it"
        say "   2  Accounts, passwords and keys"
        say "   3  Firewall and port forwards"
        say "   4  Network, routes, other machines"
        say "   5  Logs"
        say "   6  Save the configuration and put it back"
        say "   7  LOCKED OUT: get back in at the console"
        ask "Topic number (Enter goes back):"
        case "$ANS" in
            '') break ;;
            7) cheat_lockout > "$CL_F"; page "$CL_F"; continue ;;
            [1-6]) dc_t=$ANS ;;
            *) say "  Pick a number from 1 to 7."; continue ;;
        esac
        while :; do
            cheat_fill "$dc_t"
            [ -s "$CL_F" ] || { say "  Nothing for that topic on this router."; break; }
            say ""; awk -F'\t' '{print "  " NR "  " $1; print "        " $2}' "$CL_F"
            [ "$PLAT" = vyos ] && say "  (commands that start with show, set, delete, compare or commit are typed at the router's own prompt)"
            ask "Number of a command to get it ready in a shell (Enter goes back):"
            case "$ANS" in ''|*[!0-9]*) break ;; esac
            dc_c=$(line_n "$ANS" < "$CL_F" 2>/dev/null | cut -f1)
            [ -n "$dc_c" ] || { say "  There is no number $ANS."; continue; }
            case "$dc_c" in *'<'*'>'*) say "  The parts in <angle brackets> are placeholders. Replace each one, brackets too." ;; esac
            do_shell "$dc_c"
        done
    done
    rm -f "$CL_F"
}

# ---------------------------------------------------------------- 14 a fresh copy of this script
fetch_to() {   # fetch_to URL FILE [nocheck]
    rm -f "$2" "$2.err"
    if have curl; then curl -fsSL ${3:+-k} --connect-timeout 15 --max-time 180 -o "$2" "$1" 2> "$2.err"
    elif have wget; then wget -q ${3:+--no-check-certificate} -T 30 -O "$2" "$1" 2> "$2.err"
    elif have uclient-fetch; then uclient-fetch -q ${3:+--no-check-certificate} -T 30 -O "$2" "$1" 2> "$2.err"
    elif have fetch; then fetch -q ${3:+--no-verify-peer} -T 30 -o "$2" "$1" 2> "$2.err"
    elif [ "$OSK" = OpenBSD ] && have ftp; then ftp -V -o "$2" "$1" 2> "$2.err"
    else say "this box has no curl, wget or fetch" > "$2.err"; return 3; fi
    [ -s "$2" ] && return 0
    [ -s "$2.err" ] || say "nothing arrived" > "$2.err"
    rm -f "$2"; return 1
}
do_refresh() {
    rf_u=${1:-$G30_SRC}
    say "== A fresh copy of this script"
    say "  If anyone could have changed this file, do not trust it. This downloads a clean copy and replaces this one."
    say "  from: $rf_u"
    say "  to:   $SELF"
    say "  fingerprint of the copy on disk now: $(sha_of "$SELF")"
    if [ -t 0 ]; then yes_ask "Download a clean copy?" || { say "  Nothing changed."; return 0; }; fi
    rf_n="$VAULT/.new.$$"
    if ! fetch_to "$rf_u" "$rf_n"; then
        say "  The download failed: $(head -2 "$rf_n.err" 2>/dev/null | tr '\n' ' ')"
        rf_ok=''
        if grep -qiE 'certificate|ssl|tls|verify' "$rf_n.err" 2>/dev/null && [ -t 0 ]; then
            say "  The router cannot check the site's certificate (often its clock is wrong, or it has no certificate list)."
            yes_ask "Try again WITHOUT the certificate check? You must then compare the fingerprint before you use it." && fetch_to "$rf_u" "$rf_n" nocheck && rf_ok=1
        fi
        if [ -z "$rf_ok" ]; then rm -f "$rf_n" "$rf_n.err"; say "  Nothing changed. By hand, from a box that has a good copy:   scp gate30.sh root@<this router>:$SELF"; return 1; fi
    fi
    rm -f "$rf_n.err"
    if ! head -1 "$rf_n" | grep -q '^#!/bin/sh' || ! grep -q 'gate30.sh - the first 30 minutes on a router' "$rf_n" || [ "$(wc -l < "$rf_n")" -lt 300 ] || ! sh -n "$rf_n" 2>/dev/null; then
        say "  What arrived is NOT this script (an error page, or a cut-off download). Nothing changed."; rm -f "$rf_n"; return 1
    fi
    say "  fingerprint of the NEW copy:         $(sha_of "$rf_n")"
    say "  Compare it with the one your lead has. The first 8 and the last 8 characters are enough."
    if [ -t 0 ]; then yes_ask "Does it match? Replace the old copy with the new one?" || { rm -f "$rf_n"; say "  Nothing changed."; return 0; }; fi
    if have shred; then shred -u "$SELF" 2>/dev/null; else rm -f "$SELF"; fi
    if cat "$rf_n" > "$SELF" 2>/dev/null; then chmod 700 "$SELF"; rm -f "$rf_n"; note "replaced this script with a fresh download"; say "  Done. Quit, and start the clean copy:   sh $SELF"
    else say "  The new copy could not be put in place. It is here: $rf_n"; return 1; fi
}

# ---------------------------------------------------------------- 13 a router with only its own command line, over SSH
# Each line: FLAG|LABEL|COMMAND   (flag v = changes by itself, so hunt does not compare it)
r_look() {
    case "$1" in
    ios) cat <<'EOT'
v|What it is|show version
v|Who is logged in right now|show users
-|Accounts and admin settings|show running-config | include username|enable|aaa|snmp-server|ip http|transport input
-|SSH settings|show ip ssh
v|Interfaces and addresses|show ip interface brief
v|Routes|show ip route
v|Access lists (the firewall rules)|show access-lists
-|Port forwards and address rewrites|show running-config | include ip nat
v|Connections being rewritten right now (who talks to whom)|show ip nat translations
-|Scripts and timed jobs the router runs by itself|show running-config | include event manager|kron|action
-|Whole configuration (this is your backup)|show running-config
EOT
    ;;
    asa) cat <<'EOT'
v|What it is|show version
v|Who is logged in right now|show ssh sessions
-|Accounts|show running-config username
-|Who may reach the admin doors (SSH, web, telnet)|show running-config ssh
-|Web admin access|show running-config http
-|Telnet access (should be empty)|show running-config telnet
v|Interfaces and addresses|show interface ip brief
v|Routes|show route
-|Access lists (the firewall rules)|show running-config access-list
-|Port forwards and address rewrites|show running-config nat
v|Addresses blocked with shun|show shun
v|How many connections are open|show conn count
v|VPN users logged in|show vpn-sessiondb summary
-|Whole configuration (this is your backup)|show running-config
EOT
    ;;
    fortios) cat <<'EOT'
v|What it is|get system status
v|Who is logged in right now|get system admin list
-|Admin accounts and where each may log in from|show system admin
-|Interfaces, addresses and admin doors (allowaccess)|show system interface
v|Routes|get router info routing-table all
-|Firewall policies|show firewall policy
-|Port forwards (virtual IPs)|show firewall vip
-|Scripts the firewall runs by itself (automation)|show system automation-action
-|Static routes|show router static
-|Whole configuration (this is your backup)|show
EOT
    ;;
    panos) cat <<'EOT'
v|What it is|show system info
v|Who is logged in right now|show admins
-|Admin accounts|show admins all
-|Admin doors on the management port|show interface management
v|Interfaces and addresses|show interface all
v|Routes|show routing route
-|Security rules as they run|show running security-policy
-|Port forwards and address rewrites as they run|show running nat-policy
v|Commits: every configuration change|show jobs all
v|Configuration changes: who changed what, newest first|show log config direction equal backward
v|Open sessions right now (who talks to whom)|show session all
-|Whole configuration (this is your backup)|show config running
EOT
    ;;
    junos) cat <<'EOT'
v|What it is|show version
v|Who is logged in right now|show system users
-|Accounts|show configuration system login | display set
-|Admin doors (services)|show configuration system services | display set
v|Interfaces and addresses|show interfaces terse
v|Routes|show route
-|Firewall filters|show configuration firewall | display set
-|Security zones, policies and NAT|show configuration security | display set
v|Commits: every configuration change, who and when|show system commit
-|Things the router runs by itself (event scripts)|show configuration event-options | display set
v|Open sessions right now (SRX firewalls)|show security flow session summary
-|Whole configuration (this is your backup)|show configuration | display set
EOT
    ;;
    routeros) cat <<'EOT'
v|What it is|/system resource print
v|Who is logged in right now|/user active print
-|Accounts|/user print detail
-|Admin doors: which are on and from where|/ip service print
-|Interfaces and addresses|/ip address print
v|Routes|/ip route print
-|Firewall rules|/ip firewall filter print
-|Port forwards and address rewrites|/ip firewall nat print
-|Raw rules and address lists|/ip firewall raw print
-|Timed jobs (a back door hides here)|/system scheduler print detail
-|Scripts kept on the router|/system script print
-|Proxy and SOCKS (should be off)|/ip socks print
-|Fixed DNS answers|/ip dns static print
-|VPN users kept on the router|/ppp secret print
v|Connections right now (who talks to whom)|/ip firewall connection print count-only
-|Whole configuration (this is your backup)|/export
EOT
    ;;
    esac
}
r_logs() {
    case "$1" in
    ios) cat <<'EOT'
-|LOGIN FAILURES: who failed to log in, from where|show login failures
-|CONFIGURATION CHANGES: who typed what (when archive logging is on)|show archive log config all
-|THE ROUTER'S LOG: links, access-list hits, logins, newest last|show logging
EOT
    ;;
    asa) printf '%s\n' "-|THE FIREWALL'S LOG: logins, denied connections, configuration changes|show logging" ;;
    fortios) cat <<'EOT'
-|choose the event log (logins, configuration changes)|execute log filter category 1
-|EVENTS: admin logins and configuration changes|execute log display
-|choose the traffic log|execute log filter category 0
-|TRAFFIC: what was passed and blocked|execute log display
EOT
    ;;
    panos) cat <<'EOT'
-|CONFIGURATION CHANGES: who changed what, newest first|show log config direction equal backward
-|SYSTEM: logins, failed logins, commits, newest first|show log system direction equal backward
-|THREATS: what the firewall caught, newest first|show log threat direction equal backward
EOT
    ;;
    junos) cat <<'EOT'
-|CONFIGURATION CHANGES: every commit, who and when|show system commit
-|COMMANDS TYPED on the router (when that logging is on)|show log interactive-commands | last 60
-|THE ROUTER'S LOG: logins, links, daemons, newest last|show log messages | last 80
EOT
    ;;
    routeros) cat <<'EOT'
-|LOGINS: who logged in or failed, from where|/log print where topics~"account"
-|CONFIGURATION CHANGES: what was changed and by whom|/log print where topics~"system"
-|ERRORS and critical events|/log print where topics~"error|critical"
-|EVERYTHING, newest last|/log print
EOT
    ;;
    esac
}
r_pre() {
    case "$1" in
        ios) say "terminal length 0"; say "terminal width 0" ;;
        asa) say "terminal pager 0" ;;
        fortios) say "config system console"; say "set output standard"; say "end" ;;
        panos) say "set cli pager off" ;;
        junos) say "set cli screen-length 0" ;;
    esac
}
r_bye() { case "$1" in routeros) say "/quit" ;; *) say "exit" ;; esac; }
# r_change block|unblock|save ADDRESS : the router's own commands for it. Nothing printed = do it by hand.
r_change() {
    rc_a=$2
    case "$R_TYPE:$1" in
        ios:block) say "configure terminal"; say "ip route $rc_a 255.255.255.255 Null0"; say "end" ;;
        ios:unblock) say "configure terminal"; say "no ip route $rc_a 255.255.255.255 Null0"; say "end" ;;
        ios:save|asa:save) say "write memory" ;;
        asa:block) say "shun $rc_a" ;;
        asa:unblock) say "no shun $rc_a" ;;
        fortios:block) say "config router static"; say "edit 0"; say "set dst $rc_a 255.255.255.255"; say "set blackhole enable"; say "set comment gate30"; say "next"; say "end" ;;
        panos:block) say "configure"; say "set address gate30-bad-$rc_a ip-netmask $rc_a/32"
            say "set rulebase security rules gate30-block-$rc_a from any to any source gate30-bad-$rc_a destination any application any service any action deny"
            say "move rulebase security rules gate30-block-$rc_a top"; say "commit"; say "exit" ;;
        panos:unblock) say "configure"; say "delete rulebase security rules gate30-block-$rc_a"; say "delete address gate30-bad-$rc_a"; say "commit"; say "exit" ;;
        junos:block) say "configure"; say "set routing-options static route $rc_a/32 discard"; say "commit comment gate30-block"; say "exit" ;;
        junos:unblock) say "configure"; say "delete routing-options static route $rc_a/32"; say "commit comment gate30-unblock"; say "exit" ;;
        routeros:block) say "/ip firewall address-list add list=gate30-bad address=$rc_a comment=gate30"
            say ':if ([:len [/ip firewall raw find comment="gate30-in"]] = 0) do={/ip firewall raw add chain=prerouting src-address-list=gate30-bad action=drop comment="gate30-in"}'
            say ':if ([:len [/ip firewall raw find comment="gate30-out"]] = 0) do={/ip firewall raw add chain=prerouting dst-address-list=gate30-bad action=drop comment="gate30-out"}' ;;
        routeros:unblock) say "/ip firewall address-list remove [find list=gate30-bad address=$rc_a]" ;;
    esac
}
r_how() {
    case "$R_TYPE" in
        ios) say "a null route: the router throws away everything sent TO that address, so nothing it starts gets an answer" ;;
        asa) say "shun: the firewall's own instant block. It is gone after a restart" ;;
        fortios) say "a blackhole route: the firewall throws away everything sent TO that address" ;;
        panos) say "a deny rule moved to the top, then a commit. A commit also applies changes other admins left waiting" ;;
        junos) say "a discard route: the router throws away everything sent TO that address" ;;
        routeros) say "an address list that two raw rules drop, before any other rule is read" ;;
    esac
}
r_ssh() {   # r_ssh COMMAND-FILE OUTPUT-FILE : one SSH session. ssh asks for the password itself.
    rs_t=-tt; [ "$R_TYPE" = routeros ] && rs_t=-T
    if ssh -V 2>&1 | grep -qi dropbear; then rs_o=-y; [ "$rs_t" = -tt ] && rs_t=-t
    else rs_o="-o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new"; fi
    # shellcheck disable=SC2086
    ssh $rs_t $rs_o $R_OLD -p "$R_PORT" "$R_USER@$R_HOST" < "$1" > "$2.raw" 2> "$2.err"
    rs_r=$?
    if grep -qi 'accept-new' "$2.err" 2>/dev/null; then
        # shellcheck disable=SC2086
        ssh $rs_t -o ConnectTimeout=15 $R_OLD -p "$R_PORT" "$R_USER@$R_HOST" < "$1" > "$2.raw" 2> "$2.err"; rs_r=$?
    fi
    if grep -qiE 'no matching (key exchange|host key|cipher)' "$2.err" 2>/dev/null && [ -z "$R_OLD" ]; then
        say "  This router only speaks old, weak SSH settings. Using them for this router only, and trying again."
        R_OLD="-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1 -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o Ciphers=+aes128-cbc,aes256-cbc,3des-cbc"
        # shellcheck disable=SC2086
        ssh $rs_t $rs_o $R_OLD -p "$R_PORT" "$R_USER@$R_HOST" < "$1" > "$2.raw" 2> "$2.err"; rs_r=$?
    fi
    tr -d '\r' < "$2.raw" | awk '{gsub(/\033\[[0-9;?]*[A-Za-z]/, ""); gsub(/[\001-\010\013-\037\177]/, ""); print}' > "$2"
    rm -f "$2.raw"
    if [ ! -s "$2" ]; then say "  Nothing came back from $R_HOST: $(grep -v '^Warning: Permanently added' "$2.err" 2>/dev/null | head -2 | tr '\n' ' ')"; return 1; fi
    return 0
}
# r_run LIST-FILE OUT-FILE : send every command of a LABEL|COMMAND list, then cut the answer into named parts
r_run() {
    rr_c="$R_DIR/.cmd.$$"
    {
        r_pre "$R_TYPE"
        while IFS='|' read -r rr_v rr_l rr_x; do
            [ -n "$rr_x" ] || continue
            [ "$R_TYPE" = routeros ] && say ":put \"=====G30 $rr_l\""
            say "$rr_x"
        done < "$1"
        r_bye "$R_TYPE"
    } > "$rr_c"
    say "  Connecting to $R_USER@$R_HOST. Type the password when ssh asks (this script never sees it)."
    r_ssh "$rr_c" "$2.all"; rr_r=$?
    rm -f "$rr_c"
    [ "$rr_r" = 0 ] || return 1
    if [ "$R_TYPE" = routeros ]; then mv "$2.all" "$2"
    else
        # the router repeats each command after its prompt: that line starts the next named part
        awk 'FILENAME == ARGV[1] {i = index($0, "|"); r = substr($0, i + 1); j = index(r, "|"); if (j > 0 && length(r) > j) {n++; lab[n] = substr(r, 1, j - 1); cmd[n] = substr(r, j + 1)}; next}
             {if (k < n && index($0, cmd[k + 1]) > 0 && length($0) < length(cmd[k + 1]) + 70) {k++; print "=====G30 " lab[k]; next} print}' "$1" "$2.all" > "$2"
        rm -f "$2.all"
    fi
    grep -qiE 'invalid input|unknown command|syntax error|not authorized|permission denied|command not found|bad command' "$2" 2>/dev/null &&
        say "  [!] The router refused some commands. If it says not allowed: log in with an admin account (on Cisco: one that lands in enable mode)."
    return 0
}
r_part() { awk -v l="=====G30 $2" '$0 == l {p = 1; next} /^=====G30 / {p = 0} p' "$1"; }
r_pick() {
    mkdir -p "$VAULT/remote"
    rp_l=$(ls "$VAULT/remote" 2>/dev/null)
    R_DIR=''
    if [ -n "$rp_l" ]; then
        say "  Routers set up before:"; printf '%s\n' "$rp_l" | awk '{print "   " NR "  " $0}'
        ask "Number to use one, or N for a new one (Enter cancels):"
        case "$ANS" in '') return 1 ;; n|N) ;; *[!0-9]*) return 1 ;; *) rp_n=$(printf '%s\n' "$rp_l" | line_n "$ANS" 2>/dev/null); [ -n "$rp_n" ] && R_DIR="$VAULT/remote/$rp_n" ;; esac
    fi
    if [ -z "$R_DIR" ]; then
        say "  What kind of router is it?"
        say "   1  Cisco IOS or IOS-XE (router, switch)      4  Palo Alto PAN-OS"
        say "   2  Cisco ASA firewall                        5  Juniper Junos"
        say "   3  Fortinet FortiGate (FortiOS)              6  MikroTik RouterOS"
        say "   (pfSense, OPNsense, OpenWrt, VyOS, EdgeOS and Linux routers have a shell: copy this script ONTO them and run it there)"
        ask "Number (Enter cancels):"
        case "$ANS" in 1) rp_t=ios ;; 2) rp_t=asa ;; 3) rp_t=fortios ;; 4) rp_t=panos ;; 5) rp_t=junos ;; 6) rp_t=routeros ;; *) return 1 ;; esac
        ask "Its address or name:"; rp_h=$ANS
        case "$rp_h" in ''|*[!0-9a-zA-Z:._-]*) say "  That is not an address or a name."; return 1 ;; esac
        ask "Admin account to log in with:"; rp_u=$ANS
        case "$rp_u" in ''|*[!0-9a-zA-Z._@-]*) say "  That is not an account name."; return 1 ;; esac
        ask "SSH port (Enter for 22):"; rp_p=${ANS:-22}
        case "$rp_p" in *[!0-9]*) rp_p=22 ;; esac
        R_DIR="$VAULT/remote/$rp_t-$rp_h"; mkdir -p "$R_DIR"
        printf '%s %s %s %s\n' "$rp_t" "$rp_u" "$rp_h" "$rp_p" > "$R_DIR/target"
    fi
    read -r R_TYPE R_USER R_HOST R_PORT < "$R_DIR/target" || return 1
    R_OLD=''
    return 0
}
r_collect() {
    r_look "$R_TYPE" > "$R_DIR/.look"
    rc_o="$R_DIR/collect-$(date +%Y%m%d-%H%M%S).txt"
    r_run "$R_DIR/.look" "$rc_o" || return 1
    [ -e "$R_DIR/first" ] || say "$rc_o" > "$R_DIR/first"
    say "$rc_o" > "$R_DIR/last"
    say "  Saved: $rc_o   ($(wc -l < "$rc_o" | tr -d ' ') lines, fingerprint $(sha_of "$rc_o" | cut -c1-16))"
    say "  It holds the whole configuration, so it is also your backup, and it is already OFF the router."
    note "collected $R_TYPE router $R_HOST: $rc_o"
}
r_show() {
    rs_f=$(cat "$R_DIR/last" 2>/dev/null); [ -s "$rs_f" ] || { say "  Nothing collected yet. Do choice 1 first."; return 0; }
    while :; do
        say ""; say "  From ${rs_f##*/}:"
        grep '^=====G30 ' "$rs_f" | sed 's/^=====G30 //' | awk '{print "   " NR "  " $0}'
        ask "Number to read a part, A for the whole file, Enter to go back:"
        case "$ANS" in
            '') return 0 ;;
            a|A) page "$rs_f" ;;
            *[!0-9]*) ;;
            *) rs_l=$(grep '^=====G30 ' "$rs_f" | sed 's/^=====G30 //' | line_n "$ANS" 2>/dev/null)
               [ -n "$rs_l" ] && { { say "=== $rs_l"; r_part "$rs_f" "$rs_l"; } > "$R_DIR/.part"; page "$R_DIR/.part"; } ;;
        esac
        [ -t 0 ] || return 0
    done
}
r_hunt() {
    rh_a=$(cat "$R_DIR/first" 2>/dev/null); [ -s "$rh_a" ] || { say "  Nothing collected yet. Do choice 1 first."; return 0; }
    say "  Collecting again to compare with ${rh_a##*/}..."
    r_collect || return 1
    rh_b=$(cat "$R_DIR/last"); rh_h=0
    say ""; say "== What changed on $R_HOST   (+ is new, - is gone)"
    while IFS='|' read -r rh_v rh_l rh_x; do
        [ "$rh_v" = v ] && continue
        r_part "$rh_a" "$rh_l" | grep -vE '^(Building configuration|Current configuration|! Last configuration|! NVRAM|ntp clock-period|: Written by|#config-version|#conf_file_ver|# [a-z]{3}/[0-9]{2}/[0-9]{4}|## Last (commit|changed))' > "$R_DIR/.a"
        r_part "$rh_b" "$rh_l" | grep -vE '^(Building configuration|Current configuration|! Last configuration|! NVRAM|ntp clock-period|: Written by|#config-version|#conf_file_ver|# [a-z]{3}/[0-9]{2}/[0-9]{4}|## Last (commit|changed))' > "$R_DIR/.b"
        rh_c=$( { awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "    + " $0}' "$R_DIR/.a" "$R_DIR/.b"; awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "    - " $0}' "$R_DIR/.b" "$R_DIR/.a"; } )
        if [ -n "$rh_c" ]; then rh_h=$((rh_h + 1)); say "[!] $rh_l: CHANGED"; printf '%s\n' "$rh_c" | head -30; else say "[ok] $rh_l: the same"; fi
    done < "$R_DIR/.look"
    rm -f "$R_DIR/.a" "$R_DIR/.b"
    [ "$rh_h" = 0 ] && say "Nothing changed in the configuration. Run this again every 30 minutes."
    note "hunt on router $R_HOST: $rh_h parts changed"
}
r_logshow() {
    r_logs "$R_TYPE" > "$R_DIR/.logs"
    rl_o="$R_DIR/logs-$(date +%Y%m%d-%H%M%S).txt"
    r_run "$R_DIR/.logs" "$rl_o" || return 1
    say "  The router's logs, the most important first. Saved: $rl_o"
    page "$rl_o"
}
r_do() {   # r_do block|unblock|save [ADDRESS]
    rd_a=$2
    if [ "$1" != save ]; then
        if [ -z "$rd_a" ]; then ask "Address (Enter cancels):"; rd_a=$ANS; fi
        [ -n "$rd_a" ] || return 0
        case "$rd_a" in *[!0-9.]*|'') say "  Type one IPv4 address, like 203.0.113.7."; return 0 ;; esac
        if [ "$1" = block ]; then may_block "$rd_a" || return 0; fi
    fi
    r_change "$1" "$rd_a" > "$R_DIR/.chg"
    if [ ! -s "$R_DIR/.chg" ]; then
        case "$R_TYPE:$1" in
            fortios:unblock) say "  On FortiOS find the route's number first:   show router static   (look for the comment gate30)"
                             say "  then:   config router static   ;   delete <number>   ;   end" ;;
            fortios:save|panos:save|junos:save|routeros:save) say "  This kind of router keeps a change as soon as it is made (or committed). There is nothing more to save." ;;
            *) say "  The script has no command for that on this kind of router. Use its cheat sheet (choice 8)." ;;
        esac
        return 0
    fi
    say "  These are the router's own commands for it:"; sed 's/^/      /' "$R_DIR/.chg"
    [ "$1" = block ] && say "  How it blocks: $(r_how)."
    yes_ask "  CHANGES the router $R_HOST. Send them?" || { say "  Nothing sent."; return 0; }
    { r_pre "$R_TYPE"; cat "$R_DIR/.chg"; r_bye "$R_TYPE"; } > "$R_DIR/.chgl"
    say "  Connecting to $R_USER@$R_HOST. Type the password when ssh asks (this script never sees it)."
    r_ssh "$R_DIR/.chgl" "$R_DIR/.chgo" || return 1
    say "  What the router answered:"; tail -n 15 "$R_DIR/.chgo" | sed 's/^/      /'
    case "$1" in
        block) grep -qxF "$rd_a" "$R_DIR/blocked" 2>/dev/null || say "$rd_a" >> "$R_DIR/blocked"; note "BLOCKED $rd_a on router $R_HOST"
               case "$R_TYPE" in ios|asa) say "  It works now. To keep it after a restart, save the configuration (choice 7)." ;; esac ;;
        unblock) grep -vxF "$rd_a" "$R_DIR/blocked" > "$R_DIR/blocked.n" 2>/dev/null; mv "$R_DIR/blocked.n" "$R_DIR/blocked" 2>/dev/null; note "unblocked $rd_a on router $R_HOST" ;;
        save) note "saved the configuration on router $R_HOST" ;;
    esac
    rm -f "$R_DIR/.chg" "$R_DIR/.chgl" "$R_DIR/.chgo"
}
r_cheat() {
    {
        say "== The router's own commands ($R_TYPE). Type them at ITS prompt."
        say "-- Look"; r_look "$R_TYPE" | awk '{i = index($0, "|"); r = substr($0, i + 1); j = index(r, "|"); printf "   %-58s %s\n", substr(r, j + 1), substr(r, 1, j - 1)}'
        say "-- Logs"; r_logs "$R_TYPE" | awk '{i = index($0, "|"); r = substr($0, i + 1); j = index(r, "|"); printf "   %-58s %s\n", substr(r, j + 1), substr(r, 1, j - 1)}'
        say "-- Block an address (shown for 203.0.113.7)"; r_change block 203.0.113.7 | sed 's/^/   /'
        say "-- Undo the block"; r_change unblock 203.0.113.7 | sed 's/^/   /'
        say "-- A new password for an admin (type it on the router, never into a script)"
        case "$R_TYPE" in
            ios) say "   configure terminal ; username <name> privilege 15 secret <new password> ; enable secret <new password> ; end ; write memory" ;;
            asa) say "   configure terminal ; username <name> password <new password> privilege 15 ; enable password <new password> ; end ; write memory" ;;
            fortios) say "   config system admin ; edit <name> ; set password <new password> ; next ; end" ;;
            panos) say "   configure ; set mgt-config users <name> password      (it asks twice) ; commit" ;;
            junos) say "   configure ; set system login user <name> authentication plain-text-password      (it asks twice) ; commit" ;;
            routeros) say "   /user set <name> password=<new password>          and for your own account:   /password" ;;
        esac
    } > "$R_DIR/.cheat"
    page "$R_DIR/.cheat"
    [ -t 0 ] && yes_ask "Open the router's own command line now (ssh)?" && ssh -p "$R_PORT" "$R_USER@$R_HOST"
    return 0
}
do_remote() {
    have ssh || { say "This box has no ssh program, so it cannot reach another router. Run the script from a box that has ssh."; return 1; }
    say "== A router with only its own command line, worked on from $HOST over SSH"
    r_pick || return 0
    while :; do
        say ""
        say "== $R_TYPE router $R_HOST (login $R_USER, port $R_PORT)"
        say "   1  Collect: read everything important and save it here (also your backup)   (read only)"
        say "   2  Read a part of the last collect: accounts, rules, port forwards, routes...  (read only)"
        say "   3  Hunt: collect again and show what changed since the first one            (read only)"
        say "   4  Logs: the important ones, most important first                           (read only)"
        say "   5  Block an address                                                          CHANGES the router"
        say "   6  Unblock an address                                                        CHANGES the router"
        say "   7  Save the running configuration so it survives a restart                  CHANGES the router"
        say "   8  Cheat sheet: this router's own commands, and open its command line"
        say "   9  Known tricks: the usual back doors, looked for in the last collect        (read only)"
        say "   Enter  back"
        ask "Choice:"
        case "$ANS" in
            '') return 0 ;;
            1) r_collect ;; 2) r_show ;; 3) r_hunt ;; 4) r_logshow ;;
            5) r_do block ;; 6) r_do unblock ;; 7) r_do save ;; 8) r_cheat ;; 9) r_tricks ;;
            *) say "  Pick one of the numbers." ;;
        esac
        [ -t 0 ] || return 0
    done
}

# ---------------------------------------------------------------- notes, menu, start
do_note() { dn_t=$*; if [ -z "$dn_t" ]; then ask "Type the note (what you did, and why):"; dn_t=$ANS; fi; [ -n "$dn_t" ] && { note "NOTE: $dn_t"; say "  Written down."; }; }
do_notes() { if [ -s "$NOTES" ]; then page "$NOTES"; else say "No notes yet."; fi; }
# ---------------------------------------------------------------- the outside, the inside, small tools
# awk has no address arithmetic of its own: these two functions are put in front of the awk programs that need it.
AWKNET='function ip2n(s,  a) { if (split(s, a, ".") != 4) return -1; return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
function innet(ip, net,  p, b, n, m, z, i) { p = net; b = 32; i = index(net, "/"); if (i) { p = substr(net, 1, i - 1); b = substr(net, i + 1) + 0 } n = ip2n(p); m = ip2n(ip); if (n < 0 || m < 0 || b < 0 || b > 32) return 0; z = 2 ^ (32 - b); return int(n / z) == int(m / z) }
'
# out_if : the interface the default route leaves by. That side is "the outside".
out_if() {
    oi=$(sed -n 's/^OUTIF=//p' "$VAULT/outside.txt" 2>/dev/null | head -1)
    [ -n "$oi" ] && { say "$oi"; return 0; }
    if have ip; then oi=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}'); fi
    [ -n "$oi" ] || oi=$(route -n get default 2>/dev/null | awk '$1 == "interface:" {print $2; exit}')
    [ -n "$oi" ] || oi=$(netstat -rn 2>/dev/null | awk '$1 == "default" {print $NF; exit}')
    say "$oi"
}
if_ok() { case "$1" in ''|*[!A-Za-z0-9._:@-]*) return 1 ;; esac; if have ip; then ip link show "$1" >/dev/null 2>&1; else ifconfig "$1" >/dev/null 2>&1; fi; }
# my_nets : "interface network/bits" for every IPv4 network this router sits on
my_nets() {
    if have ip; then
        ip -o -4 addr show 2>/dev/null | awk '{print $2, $4}'
    else
        ifconfig 2>/dev/null | awk '
            function hexlen(h,  n, i, c, v) { n = 0; h = tolower(h); sub(/^0x/, "", h); for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)) - 1; v = c; while (v > 0) { n += v % 2; v = int(v / 2) } } return n }
            function dotlen(m,  a, n, i, v) { n = 0; split(m, a, "."); for (i = 1; i <= 4; i++) { v = a[i] + 0; while (v > 0) { n += v % 2; v = int(v / 2) } } return n }
            /^[A-Za-z0-9._-]+:? / && !/^[ \t]/ { i = $1; sub(/:$/, "", i) }
            /inet / { a = ""; m = ""; for (k = 1; k <= NF; k++) { if ($k == "inet") a = $(k + 1); if ($k == "netmask") m = $(k + 1); if ($k ~ /^Mask:/) m = substr($k, 6) } sub(/^addr:/, "", a)
                      if (a == "") next; if (index(a, "/")) { print i, a; next }
                      if (m ~ /^0x/) l = hexlen(m); else if (m ~ /\./) l = dotlen(m); else l = 32; print i, a "/" l }'
    fi
}
# inside_nets : the networks on every side but the outside (and not the router talking to itself)
inside_nets() { in_o=$(out_if); my_nets | awk -v o="$in_o" '$1 != o && $1 !~ /^lo[0-9]*$/ && $2 !~ /^127\./ {print $2}'; }
# plain_ports "22, 80 abc 99999" -> "22 80" : only real port numbers survive
plain_ports() {
    for pp in $(printf '%s' "$1" | tr ',;' '  ' | tr -cd '0-9 \n'); do
        case "$pp" in ''|*[!0-9]*) continue ;; esac
        [ "$pp" -ge 1 ] && [ "$pp" -le 65535 ] && printf '%s ' "$pp"
    done | sed 's/ $//'
}
# through_ports "80 8080@192.168.1.10 junk" -> "80 8080@192.168.1.10" : a port, or a port for one inside box
through_ports() {
    for tp in $(printf '%s' "$1" | tr ',;' '  '); do
        tp_p=${tp%%@*}; tp_a=''
        case "$tp" in *@*) tp_a=${tp#*@} ;; esac
        case "$tp_p" in ''|*[!0-9]*) continue ;; esac
        { [ "$tp_p" -ge 1 ] && [ "$tp_p" -le 65535 ]; } || continue
        if [ -n "$tp_a" ]; then
            case "$tp_a" in *[!0-9.]*|'') continue ;; *.*.*.*) ;; *) continue ;; esac
            printf '%s@%s ' "$tp_p" "$tp_a"
        else printf '%s ' "$tp_p"; fi
    done | sed 's/ $//'
}
commas() { printf '%s' "$*" | tr -s ' ' ',' | sed 's/^,//; s/,$//'; }
# Is a routing protocol set up on this router? Its neighbours talk to it from outside, so a lockdown must know.
routing_in_use() {
    case "$PLAT" in
        vyos) vcfg | grep -E '^set protocols (ospf|ospfv3|bgp|rip|isis) ' | awk '{print $3}' | sort -u | tr '\n' ' ' ;;
        *) for ru_f in /etc/frr/frr.conf /etc/quagga/ospfd.conf /etc/quagga/bgpd.conf /etc/bird.conf /etc/bird/bird.conf /usr/local/etc/frr/frr.conf /etc/ospfd.conf /etc/bgpd.conf /usr/local/etc/bird.conf; do
               [ -s "$ru_f" ] && grep -E -i '^[[:space:]]*(router (ospf|bgp|rip)|protocol (ospf|bgp|rip)|area |neighbor )' "$ru_f" 2>/dev/null | awk '{print tolower($2)}' | grep -E 'ospf|bgp|rip'
           done | sort -u | tr '\n' ' ' ;;
    esac
}
# the PIDs of this script and everything above it, so it never ends its own session
my_pids() {
    mp=$$
    while [ -n "$mp" ] && [ "$mp" != 0 ] && [ "$mp" != 1 ]; do
        say "$mp"
        if [ -r "/proc/$mp/stat" ]; then mp=$(sed 's/^.*) [A-Za-z] //' "/proc/$mp/stat" 2>/dev/null | cut -d' ' -f1)
        else mp=$(ps -o ppid= -p "$mp" 2>/dev/null | tr -d ' '); fi
    done
}
# ---------------------------------------------------------------- known tricks: checked fresh, no saved copy needed
bad() { say "[!] $*"; }
procs() {   # PID USER COMMAND for every program
    case "$(uname -s)" in
        Linux) ps -ww -eo pid=,user=,args= 2>/dev/null || ps w 2>/dev/null | awk 'NR > 1 {p = $1; u = $2; $1 = $2 = $3 = $4 = ""; print p, u, $0}' ;;
        *) ps -axww -o pid= -o user= -o args= 2>/dev/null ;;
    esac
}
fwd_list() {   # one line per port forward: OUTSIDE-PORT INSIDE-ADDRESS INSIDE-PORT
    case "$PLAT:$FWK" in
        *:pf) pfctl -sn 2>/dev/null | awk '$1 == "rdr" && /->/ {p = "all"; t = ""; q = ""; for (i = 1; i <= NF; i++) {if ($i == "port" && $(i + 1) == "=" && t == "") p = $(i + 2); if ($i == "->") {t = $(i + 1); if ($(i + 2) == "port") q = $(i + 3)}} if (q == "") q = p; print p, t, q}' ;;
        openwrt:*) owrt_fw_facts | awk -v q="'" '$1 == "redirect:" && !/target=.SNAT/ && !/enabled=.0/ {o = ""; t = ""; p = ""; for (i = 2; i <= NF; i++) {v = $i; gsub(q, "", v); if (v ~ /^src_dport=/) o = substr(v, 11); if (v ~ /^dest_ip=/) t = substr(v, 9); if (v ~ /^dest_port=/) p = substr(v, 11)} if (p == "") p = o; if (t != "") print (o == "" ? "all" : o), t, (p == "" ? "all" : p)}' ;;
        vyos:*) vcfg | awk -v q="'" '$2 == "nat" && $3 == "destination" && $4 == "rule" {r = $5; v = $NF; gsub(q, "", v); s[r] = 1; if ($6 == "destination" && $7 == "port") o[r] = v; if ($6 == "translation" && $7 == "address") t[r] = v; if ($6 == "translation" && $7 == "port") p[r] = v; if ($6 == "disable") d[r] = 1}
                    END {for (r in s) if (!(r in d) && (r in t)) print ((r in o) ? o[r] : "all"), t[r], ((r in p) ? p[r] : ((r in o) ? o[r] : "all"))}' ;;
        *:nft) nft list ruleset 2>/dev/null | awk '/dnat/ {o = "all"; tt = ""; for (i = 1; i < NF; i++) {if ($i == "dport") o = $(i + 1); if ($i == "to") tt = $(i + 1)} if (tt == "") next; n = split(tt, a, ":"); print o, a[1], (n > 1 ? a[2] : o)}' ;;
        *:iptables) iptables -t nat -S 2>/dev/null | awk '/-j DNAT/ {o = "all"; tt = ""; for (i = 1; i < NF; i++) {if ($i == "--dport") o = $(i + 1); if ($i == "--to-destination") tt = $(i + 1)} if (tt == "") next; n = split(tt, a, ":"); print o, a[1], (n > 1 ? a[2] : o)}' ;;
    esac
}
pf_reload_hint() { case "$PLAT" in opnsense) say "configctl filter reload" ;; pfsense) say "/etc/rc.filter_configure" ;; *) say "pfctl -f /etc/pf.conf" ;; esac; }
tk_fw() {
    case "$PLAT:$FWK" in
        *:pf)
            pfctl -si 2>/dev/null | grep -q 'Status: Enabled' || bad "The firewall (pf) is OFF: nothing is filtered.   Turn it on:  pfctl -e   and then load its rules again:  $(pf_reload_hint)"
            tf_r=$(pfctl -sr 2>/dev/null)
            [ -n "$tf_r" ] || bad "pf has NO rules loaded: everything passes.   Load them again:  $(pf_reload_hint)"
            printf '%s\n' "$tf_r" | awk '/^pass in / && (/ all( |$)/ || / from any to any( |$)/) && !/ port / && !/ proto (icmp|ipv6-icmp|carp|pfsync|igmp|ospf)/ && !/ on lo0 / && !/gate30/' | head -5 | while read -r tf_l; do
                bad "A rule lets EVERYTHING in: $(printf '%s' "$tf_l" | cut -c1-120)"
            done ;;
        openwrt:*)
            nft list table inet fw4 >/dev/null 2>&1 || iptables -S 2>/dev/null | grep -q zone_ || bad "The firewall is NOT loaded: nothing is filtered.   Start it:  /etc/init.d/firewall restart"
            owrt_fw_facts | awk '
                $1 == "zone:" && (/ name=.wan/ || / network=.wan/) {
                    if ($0 ~ / input=.ACCEPT/) print "The outside (wan) zone lets everything reach the router itself (input ACCEPT). It should be REJECT or DROP: menu 5 shows the zones."
                    if ($0 ~ / forward=.ACCEPT/) print "The outside (wan) zone forwards everything to the inside (forward ACCEPT). It should be REJECT or DROP." }
                $1 == "defaults:" && / forward=.ACCEPT/ { print "The firewall default forwards everything between the sides (defaults forward ACCEPT)." }
                $1 == "rule:" && / target=.ACCEPT/ && / src=.(wan|\*)/ && !/ (dest_port|proto|src_ip|dest_ip|icmp_type|src_mac)=/ && !/ enabled=.0/ { print "A rule lets everything in from the outside:" $0 }
                $1 == "forwarding:" && / src=.wan/ { print "The outside is forwarded to the inside with no port forward:" $0 }' | while read -r tf_l; do bad "$tf_l"; done ;;
        vyos:*)
            tf_c=$(vcfg | grep -E '^set firewall ')
            if [ -z "$tf_c" ]; then bad "The router's configuration has NO firewall rules at all: it passes everything and answers on every side."
            else
                printf '%s\n' "$tf_c" | grep -E "default-action '?accept" | while read -r tf_l; do bad "Default action ACCEPT: ${tf_l#set firewall }"; done
                if printf '%s\n' "$tf_c" | grep -q '^set firewall ipv4 '; then
                    for tf_h in input forward; do
                        printf '%s\n' "$tf_c" | grep -E -q "^set firewall ipv4 $tf_h filter default-action '?(drop|reject)" || bad "firewall ipv4 $tf_h filter has no default-action drop: whatever no rule names is ACCEPTED."
                    done
                fi
                printf '%s\n' "$tf_c" | awk '{ r = ""; for (i = 1; i <= NF; i++) if ($i == "rule") { for (j = 3; j <= i + 1; j++) r = r " " $j; rest = ""; for (j = i + 2; j <= NF; j++) rest = rest " " $j; break }
                      if (r == "") next
                      if (rest ~ /^ action .?accept/) acc[r] = 1; else if (rest !~ /^ (description|log|action)/) cond[r] = 1 }
                    END { for (r in acc) if (!(r in cond)) print r }' | while read -r tf_l; do bad "A rule accepts everything, with no condition: $tf_l"; done
            fi ;;
        *:nft)
            tf_r=$(nft list ruleset 2>/dev/null | own_out)
            if [ -z "$tf_r" ]; then bad "No firewall rules are loaded (nftables is empty): everything passes."
            else
                printf '%s\n' "$tf_r" | awk '$1 == "chain" {c = $2; h = 0} /hook (input|forward)/ {h = 1} h { l = $0; gsub(/counter|packets [0-9]+ bytes [0-9]+|comment "[^"]*"/, "", l); gsub(/^[ \t]+|[ \t]+$/, "", l); if (l == "accept") print c }' | sort -u | while read -r tf_l; do bad "The nftables chain $tf_l has a rule that accepts everything."; done
            fi ;;
        *:iptables)
            tf_r=$(iptables -S 2>/dev/null | grep -v GATE30)
            if ! printf '%s\n' "$tf_r" | grep -q -- '^-A' && ! printf '%s\n' "$tf_r" | grep -q -E -- '^-P (INPUT|FORWARD) DROP'; then bad "iptables has no rules and its policy is ACCEPT: everything passes."; fi
            printf '%s\n' "$tf_r" | grep -E -- '^-A (INPUT|FORWARD) -j ACCEPT$' | while read -r tf_l; do bad "A rule accepts everything: $tf_l"; done ;;
        *:ipfw) ipfw list 2>/dev/null | grep -E '^[0-9]+ allow ip from any to any$' | grep -v '^65535 ' | while read -r tf_l; do bad "A rule accepts everything: $tf_l"; done ;;
        *) bad "No firewall was found on this router (no pf, nftables, iptables or ipfw answers)." ;;
    esac
}
tk_doors() {   # the router's own admin doors, seen from the outside
    td_l=$(listeners | awk '$1 ~ /^tcp/ && $2 !~ /^(127\.|\[::1\]|::1)/ {n = $2; sub(/.*[:.]/, "", n); print n}' | sort -un | tr '\n' ' ')
    td_o=$(out_if)
    if lock_on && lock_live; then return 0; fi
    case "$PLAT:$FWK" in
        *:pf)
            td_r=$(pfctl -sr 2>/dev/null | grep '^pass in ' | grep -v gate30)
            for td_p in 22 80 443 8443 23; do
                case " $td_l " in *" $td_p "*) ;; *) continue ;; esac
                td_n=$(awk -v n="$td_p/tcp" '$2 == n {print $1; exit}' /etc/services 2>/dev/null)
                td_h=$(printf '%s\n' "$td_r" | awk -v o="$td_o" -v p="$td_p" -v n="${td_n:-none}" '
                    ($0 ~ (" port = " p "( |$)") || $0 ~ (" port = " n "( |$)")) && ($0 ~ (" on " o " ") || $0 !~ / on /) && (/ from any / || / all /) {print; exit}')
                [ -n "$td_h" ] && bad "The outside can reach the router's own $(door_name "$td_p" | cut -d: -f1) (port $td_p). The rule: $(printf '%s' "$td_h" | cut -c1-110)"
            done ;;
        openwrt:*)
            owrt_fw_facts | awk -v q="'" '$1 == "rule:" && / target=.ACCEPT/ && / src=.wan/ && !/ dest=/ && !/ enabled=.0/ && / dest_port=/ {l = $0; sub(/.* dest_port=/, "", l); gsub(q, "", l); sub(/ [a-z_]+=.*/, "", l); n = split(l, a, " "); for (i = 1; i <= n; i++) if (a[i] ~ /^(22|23|80|443|8080|8443)$/) print a[i]}' | sort -u | while read -r td_p; do
                bad "A rule lets the outside reach the router's own $(door_name "$td_p" | cut -d: -f1) (port $td_p). Menu 5 shows the rule."
            done ;;
        vyos:*)
            if ! vcfg | grep -E -q "^set firewall ipv4 input filter default-action '?(drop|reject)" && ! vcfg | grep -q '^set firewall name '; then
                for td_p in 22 80 443 23; do
                    case " $td_l " in *" $td_p "*) bad "The router's own $(door_name "$td_p" | cut -d: -f1) (port $td_p) answers on EVERY side, the outside too: no rule guards the router itself. Menu 15 closes the outside." ;; esac
                done
            fi ;;
    esac
}
tk_fwd() {
    fwd_list | while read -r tw_o tw_t tw_p; do
        if [ "$tw_p" = all ]; then bad "EVERY port from the outside is sent on to $tw_t: that whole box is open to the outside."; continue; fi
        tw_n=$(svc_num "$tw_p"); [ -n "$tw_n" ] || tw_n=$tw_p
        case " 22 23 135 139 445 3389 5900 5985 5986 " in *" $tw_n "*) bad "Port forward to an admin door: outside port $tw_o goes to $tw_t port $tw_n. If that is not a scored service it is a way back in. Menu 5 shows it." ;; esac
    done
}
pw_try() {   # pw_try HASH WORD : 0 = that word is the password, 1 = it is not, 2 = cannot be tested here
    case "$1" in '$2'*) have php || return 2; H="$1" php -r 'exit(password_verify($argv[1], getenv("H")) ? 0 : 1);' -- "$2" 2>/dev/null; return $? ;; esac
    if have perl; then H="$1" perl -e 'my $h = $ENV{H}; my $c = crypt($ARGV[0], $h); exit((defined $c && $c eq $h) ? 0 : 1)' -- "$2" 2>/dev/null; return $?; fi
    have openssl || return 2
    case "$1" in '$1$'*) pt_k=-1 ;; '$5$'*) pt_k=-5 ;; '$6$'*) pt_k=-6 ;; *) return 2 ;; esac
    pt_s=$(printf '%s' "$1" | cut -d'$' -f3)
    [ "$(openssl passwd "$pt_k" -salt "$pt_s" "$2" 2>/dev/null)" = "$1" ]
}
factory_words() { case "$PLAT" in opnsense) say "opnsense" ;; pfsense) say "pfsense" ;; vyos) say "vyos ubnt" ;; esac; say "admin password root toor changeme"; }
tk_pw() {
    for tp_f in /etc/shadow /etc/master.passwd; do
        [ -r "$tp_f" ] || continue
        while IFS=: read -r tp_u tp_h tp_r; do
            case "$tp_h" in
                '') bad "$tp_u has an EMPTY password: anyone logs in as $tp_u with no password at all. Set one now: menu 4." ;;
                '!'*|'*'*|x) ;;
                *) for tp_w in $(factory_words) "$tp_u"; do
                       if pw_try "$tp_h" "$tp_w"; then bad "$tp_u still has a FACTORY password, the one in the maker's manual. Change it now: menu 4."; break; fi
                   done ;;
            esac
        done < "$tp_f"
        break
    done
    case "$PLAT" in pfsense|opnsense)
        cfg_user_raw | while IFS='|' read -r tp_u tp_s tp_d tp_h; do
            [ -n "$tp_h" ] && [ -z "$tp_d" ] || continue
            for tp_w in $(factory_words) "$tp_u"; do
                if pw_try "$tp_h" "$tp_w"; then bad "The web page user $tp_u still has a FACTORY password, the one in the maker's manual. Change it now: menu 4."; break; fi
            done
        done ;;
    esac
    awk -F: -v p="$PLAT" '$3 == 0 && $1 != "root" && !($1 == "toor" && p ~ /^(pfsense|opnsense|bsd)$/) && !(p == "pfsense" && $1 == "admin") {print $1}' /etc/passwd 2>/dev/null | while read -r tp_u; do
        bad "The account $tp_u has root power (uid 0). Only root should. Menu 4 shows the accounts."
    done
    tp_k=$(key_files | wc -l | tr -d ' ')
    [ "$tp_k" -gt 0 ] && bad "$tp_k SSH key(s) log in to this router with NO password. If your team did not put them there, they are a way back in. Menu 4 lists them."
    return 0
}
STRONG='/dev/tcp/|/dev/udp/|(^|[ 	;|&(])(ba|da|a)?sh[ 	]+-i([ 	>&]|$)|mkfifo[ 	]|base64[ 	]+(-d|--decode)|(curl|wget|fetch)[^|;]*\|[ 	]*(ba|a|da)?sh|(^|[ 	;|&/(])(nc|ncat|netcat|socat)[ 	]+[^|]*(-e|-c|exec:|EXEC:)|pfctl[ 	]+-d|iptables[ 	]+-F|nft[ 	]+flush[ 	]+ruleset|meterpreter|ngrok|chisel|frpc'
LOOSE='(python[0-9.]*|perl|php)[ 	]+-[cer][ 	].*(socket|exec|system|popen|fsockopen|connect|subprocess|pty|base64)|useradd|adduser|chpasswd|authorized_keys|(^|[ 	;|&/(])(nc|ncat|netcat|socat|curl|wget|telnet)[ 	]'
tmp_runs() {   # lines of FILE that run or copy something kept in a throw-away folder (a lock or log file there is normal)
    awk '/^[ \t]*#/ {next} {for (i = 1; i <= NF; i++) if ($i ~ /^\/(tmp|dev\/shm|var\/tmp)\/./ && $i !~ /\.(lock|pid|log|sock|tmp)$/ && (i == 1 || ($(i - 1) !~ /^-/ && $(i - 1) !~ /^[0-9&]*[<>]/))) {print NR ":" $0; break}}' "$1" 2>/dev/null
}
tk_start() {   # start-up commands and timed jobs that look like a way back in
    {
        for ts_f in /etc/crontab /etc/rc.local /etc/rc.d/rc.local /etc/crontabs/* /var/spool/cron/crontabs/* /var/spool/cron/* /var/cron/tabs/* /etc/cron.d/* /config/scripts/vyos-preconfig-bootup.script /config/scripts/vyos-postconfig-bootup.script; do
            [ -f "$ts_f" ] && { grep -E -n -- "$STRONG|$LOOSE" "$ts_f" 2>/dev/null | grep -v -E '^[0-9]+:[ 	]*#'; tmp_runs "$ts_f"; } | sed "s|^|$ts_f line |"
        done
        for ts_f in /etc/local.d/* /config/scripts/* /config/scripts/*/* /etc/uci-defaults/* /etc/hotplug.d/*/* /etc/rc.conf.local /usr/local/etc/rc.syshook.d/*/* /etc/profile /root/.profile /root/.bashrc /root/.shrc /root/.cshrc; do
            [ -f "$ts_f" ] && grep -E -n -- "$STRONG" "$ts_f" 2>/dev/null | grep -v -E '^[0-9]+:[ 	]*#' | sed "s|^|$ts_f line |"
        done
        case "$PLAT" in pfsense|opnsense) grep -E '<(shellcmd|earlyshellcmd|afterfilterchangeshellcmd)>' /conf/config.xml 2>/dev/null | sed 's/^[ 	]*/config.xml start-up command: /' ;; esac
        [ "$PLAT" = vyos ] && vcfg | grep -E '^set system task-scheduler .* executable (path|arguments)' | grep -E -- "$STRONG|$LOOSE|/(tmp|dev/shm|var/tmp)/" | sed 's/^set system /configuration: /'
    } 2>/dev/null | sort -u | head -10 | while read -r ts_l; do bad "Start-up command or timed job that looks like a way back in: $(printf '%s' "$ts_l" | cut -c1-170)"; done
}
tk_tunnel() {
    if have ip; then tt_i=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//')
    else tt_i=$(ifconfig -l 2>/dev/null | tr ' ' '\n'); fi
    printf '%s\n' "$tt_i" | grep -E '^(wg|tun|tap|gre|gretap|ipip|vti|ppp|zt|tailscale|ovpn|l2tp|vxlan|gif|ipsec|ip6gre|ip6tnl|sit|nebula|utun)[0-9a-z_-]*$' | grep -v -x -E '(gre|gretap|erspan|sit|tunl|ip6tnl|ip_vti|ip6_vti|ip6gre)0' | head -6 | while read -r tt_n; do
        bad "Tunnel or dial-up interface $tt_n exists. A tunnel is a road around the firewall rules. If your team did not build it, find what made it and take it down."
    done
    procs | grep -E '(^|[ /])(openvpn|wg-quick|zerotier-one|tailscaled|ngrok|cloudflared|chisel|frpc|frps|autossh|iodined?|dns2tcp[cd]?|ptunnel|gost|rathole|ligolo[a-z-]*|sshuttle|tincd|revsocks|rsocx|socat)( |$)|ssh .* -(R|D|w) ?[0-9]' | grep -v gate30 | head -6 | while read -r tt_p tt_u tt_c; do
        bad "A tunnel or relay program is running: pid $tt_p ($tt_u) $(printf '%s' "$tt_c" | cut -c1-90). If it is not your team's: kill -9 $tt_p, then look for what starts it."
    done
}
tk_names() {
    tn_m=$(my_addrs | tr '\n' ' ')
    awk -v m=" $tn_m" -v h="$HOST" '$1 !~ /^#/ && NF >= 2 && $1 !~ /^(127\.|::1$|fe00:|ff0[0-9]:|0\.0\.0\.0$)/ && index(m, " " $1 " ") == 0 && index(tolower($0), tolower(h)) == 0 {print}' /etc/hosts 2>/dev/null | head -5 | while read -r tn_l; do
        bad "A name is answered from the hosts file, not from DNS: $tn_l. If your team did not add it, users are being sent to the wrong address."
    done
    { grep -h -E '^[ 	]*address=/' /etc/dnsmasq.conf /etc/dnsmasq.d/* /usr/local/etc/dnsmasq.conf /usr/local/etc/dnsmasq.conf.d/* /tmp/dnsmasq.d/* 2>/dev/null
      [ "$PLAT" = openwrt ] && uci show dhcp 2>/dev/null | grep -E "\.address=|dhcp_option=.*(^|[^0-9])6,"; } | head -5 | while read -r tn_l; do
        bad "The router's DNS or DHCP hands out a fixed answer: $tn_l. If your team did not set it, users are being sent to the wrong address."
    done
}
tk_clear() {
    tc_l=$(listeners)
    printf '%s\n' "$tc_l" | awk '$1 ~ /^tcp/ && $2 !~ /^(127\.|\[::1\])/ {n = $2; sub(/.*[:.]/, "", n); if (n == 23) f = 1} END {exit !f}' && bad "Telnet (port 23) is ON on the router: its passwords cross the wire in clear text. Turn it off unless it is scored."
    if printf '%s\n' "$tc_l" | awk '$1 ~ /^udp/ {n = $2; sub(/.*[:.]/, "", n); if (n == 161) f = 1} END {exit !f}'; then
        tc_s=$( { grep -h -E '^[ 	]*(ro|rw)community6?[ 	]' /etc/snmp/snmpd.conf /usr/local/etc/snmpd.conf /usr/local/share/snmp/snmpd.conf /var/etc/snmpd.conf
                  [ "$PLAT" = vyos ] && vcfg | grep -E '^set service snmp community'
                  [ "$PLAT" = openwrt ] && uci show snmpd | grep -E 'community='
                  if [ "$PLAT" = pfsense ] || [ "$PLAT" = opnsense ]; then grep -E "<(ro|rw)community>" /conf/config.xml; fi; } 2>/dev/null )
        printf '%s\n' "$tc_s" | grep -q -i -E "(^|[^a-z])(public|private)([^a-z]|$)" && bad "SNMP is ON with a well-known community name (public or private): anyone can read the router's settings with it. Change the name or turn SNMP off."
        printf '%s\n' "$tc_s" | grep -q -i -E 'rwcommunity|authorization .?rw' && bad "SNMP is ON with WRITE access: the router's settings can be changed over SNMP. Turn the write community off."
    fi
    return 0
}
tk_procs() {
    tr_me=" $(my_pids | tr '\n' ' ') "
    procs | grep -E '(^|[ /])(tcpdump|tshark|dumpcap|ettercap|bettercap|arpspoof|responder|mitmproxy|dsniff|ngrep|sslstrip)( |$)' | head -5 | while read -r tr_p tr_u tr_c; do
        case "$tr_me" in *" $tr_p "*) continue ;; esac
        bad "A program is recording or bending traffic: pid $tr_p ($tr_u) $(printf '%s' "$tr_c" | cut -c1-80). If it is not your team's: kill -9 $tr_p"
    done
    if [ -d /proc/1 ] && [ "$(uname -s)" = Linux ]; then
        for tr_d in /proc/[0-9]*; do
            tr_x=$(readlink "$tr_d/exe" 2>/dev/null) || continue
            case "$tr_x" in /tmp/*|/dev/shm/*|/var/tmp/*|/run/shm/*|*' (deleted)') say "${tr_d#/proc/} $tr_x" ;; esac
        done
    else procs | awk '$3 ~ /^\/(tmp|var\/tmp)\// {print $1, $3}'; fi | head -5 | while read -r tr_p tr_x; do
        case "$tr_me" in *" $tr_p "*) continue ;; esac
        bad "A program runs from a throw-away folder, or its file was deleted after it started: pid $tr_p  $tr_x. Save a copy if you can, then: kill -9 $tr_p"
    done
}
blocked_live() {   # is this address still blocked in the running firewall?
    bl_a=${1%/*}
    case "$PLAT:$FWK" in
        openwrt:*) uci show firewall 2>/dev/null | grep -qF "gate30-block-in-$1'" && { nft list ruleset 2>/dev/null || iptables -S 2>/dev/null; } | grep -qF "$bl_a" ;;
        vyos:*) { ip route show type blackhole; ip -6 route show type blackhole; } 2>/dev/null | grep -qF "$bl_a" ;;
        *:pf) for bl_t in gate30_bad snort2c virusprot sshguard sshlockout; do
                  pfctl -a "$(pf_anchor)" -t "$bl_t" -T show 2>/dev/null | grep -qF "$bl_a" && return 0
                  pfctl -t "$bl_t" -T show 2>/dev/null | grep -qF "$bl_a" && return 0
              done; return 1 ;;
        *:nft) nft list table inet gate30 2>/dev/null | grep -qF "$bl_a" ;;
        *:iptables) { iptables -S; ip6tables -S; } 2>/dev/null | grep -F -- "$bl_a" | grep -q DROP ;;
        *) return 0 ;;
    esac
}
tk_own() {
    if lock_on && ! lock_live; then bad "The lockdown is saved but NOT in force: a reboot or a firewall reload removed it. Put it back: menu 15, then 2."; fi
    [ -s "$BLOCKS" ] || return 0
    while read -r to_a; do
        [ -n "$to_a" ] || continue
        blocked_live "$to_a" || bad "$to_a is on your block list but is NOT blocked right now: a reboot or a firewall reload removed it. Unblock it (menu 9) and block it again (menu 8)."
    done < "$BLOCKS"
}
tricks_run() { tk_fw; tk_doors; tk_fwd; tk_pw; tk_start; tk_tunnel; tk_names; tk_clear; tk_procs; tk_own; }
do_tricks() {
    need_root || return 1
    say ""
    say "== Known tricks on $HOST, checked fresh (no saved copy needed)     $(date '+%H:%M:%S')"
    dt_f="$VAULT/.tk.$$"
    tricks_run > "$dt_f" 2>/dev/null
    dt_n=$(grep -c '^\[!\]' "$dt_f" 2>/dev/null); dt_n=${dt_n:-0}
    if [ "$dt_n" = 0 ]; then
        say "[ok] None found. Looked for: firewall off or empty, a rule that lets everything in, the router's admin doors open"
        say "     to the outside, port forwards to admin doors, empty or factory passwords, extra root accounts, SSH keys,"
        say "     odd start-up commands and timed jobs, tunnels, fixed DNS answers, telnet, weak SNMP, traffic recorders."
    else
        cat "$dt_f"
        say ""
        say "$dt_n thing(s) to look at. Each line says what it is. If your team did it, fine. If not: write down the time, tell your lead, fix it."
    fi
    rm -f "$dt_f"
    note "known tricks check: $dt_n found"
}
# ---------------------------------------------------------------- 16 who is calling out
conn_list() {   # one line per open connection the router knows: PROTO FROM TO PORT STATE (est = open, try = no answer yet)
    if [ "$FWK" = pf ]; then
        pfctl -ss 2>/dev/null | awk '{ a = 0; for (i = 3; i <= NF; i++) if ($i == "->" || $i == "<-") { a = i; break } if (!a) next
            if ($a == "->") { s = $(a - 1); d = $(a + 1) } else { s = $(a + 1); d = $3 }
            gsub(/[()]/, "", s); gsub(/[()]/, "", d)
            dp = d; if (d ~ /\]$/) { sub(/.*\[/, "", dp); sub(/\]$/, "", dp); sub(/\[[0-9]+\]$/, "", d) } else { sub(/.*:/, "", dp); sub(/:[0-9]+$/, "", d) }
            if (s ~ /\]$/) sub(/\[[0-9]+\]$/, "", s); else sub(/:[0-9]+$/, "", s)
            if ($2 !~ /^(tcp|udp)$/) dp = "-"
            st = "est"
            if ($2 == "tcp") { if ($NF ~ /SYN_SENT/) st = "try"; else if ($NF != "ESTABLISHED:ESTABLISHED") next }
            print $2, s, d, dp, st }'
    else
        { conntrack -L 2>/dev/null || cat /proc/net/nf_conntrack 2>/dev/null; } | awk '{ p = ""; s = ""; d = ""; dp = ""
            for (i = 1; i <= NF; i++) { if (p == "" && $i ~ /^(tcp|udp|icmp|icmpv6|gre|esp|sctp)$/) p = $i; if (s == "" && $i ~ /^src=/) s = substr($i, 5); if (d == "" && $i ~ /^dst=/) d = substr($i, 5); if (dp == "" && $i ~ /^dport=/) dp = substr($i, 7) }
            if (p == "" || s == "" || d == "") next
            st = "est"
            if (p == "tcp") { if ($0 ~ / SYN_SENT /) st = "try"; else if ($0 !~ / ESTABLISHED /) next }
            print p, s, d, (dp == "" ? "-" : dp), st }'
    fi
}
conn_cut() {   # end the open sessions of one address. 2 = this router has no tool for it
    if [ "$FWK" = pf ]; then pfctl -k "$1" >/dev/null 2>&1; pfctl -k 0.0.0.0/0 -k "$1" >/dev/null 2>&1; return 0; fi
    have conntrack || return 2
    conntrack -D -s "$1" >/dev/null 2>&1; conntrack -D -d "$1" >/dev/null 2>&1
    return 0
}
talk_show() {
    ts_f="$VAULT/.talk.$$"; : > "$ts_f"
    ts_i=1
    while [ "$ts_i" -le "$TALKN" ]; do
        conn_list | sort -u | sed "s/^/$ts_i /" >> "$ts_f"
        [ "$ts_i" -lt "$TALKN" ] && sleep 2
        ts_i=$((ts_i + 1))
    done
    say "== Who is calling OUT through $HOST   $(date '+%H:%M:%S')   ($TALKN looks, 2 seconds apart)"
    if [ ! -s "$ts_f" ]; then
        say "  The router shows no open connections to this script (no conntrack list and no pf state list)."
        if have nft && ! nft_track_ok; then say "  This router keeps connection tracking switched off while it only routes, so it has no list to show."; fi
        rm -f "$ts_f"; return 0
    fi
    awk -v INS="$(inside_nets | tr '\n' ' ')" -v ME=" $(my_addrs | tr '\n' ' ')" -v PR="$(tr '\n' ' ' < "$PROT" 2>/dev/null)" -v N="$TALKN" "$AWKNET"'
        BEGIN { ni = split(INS, I, " "); np = split(PR, P, " ") }
        function inside(a,  k) { for (k = 1; k <= ni; k++) if (innet(a, I[k])) return 1; return 0 }
        function prot(a,  k, e) { for (k = 1; k <= np; k++) { e = P[k]; if (e !~ /\//) e = e "/32"; if (innet(a, e)) return 1 } return 0 }
        { k = $2 " " $3 " " $4 " " $5; if (!((k, $1) in seen)) { seen[k, $1] = 1; cnt[k]++ } if ($6 == "try") tries[k]++ }
        END {
            for (k in cnt) {
                split(k, f, " "); p = f[1]; s = f[2]; d = f[3]; dp = f[4]
                if (index(s, ":") || index(d, ":")) continue
                if (s ~ /^127\./ || d ~ /^127\./ || d ~ /^(22[4-9]|23[0-9]|255)\./ || d ~ /\.255$/) continue
                me = (index(ME, " " s " ") > 0)
                if (!(inside(s) || me)) continue
                if (inside(d) || index(ME, " " d " ") > 0) continue
                w = ""; r = 2
                if (prot(d)) { w = "protected address"; r = 3 }
                else {
                    odd = (p == "tcp" || p == "udp") && dp !~ /^(53|80|443|123|67|68|853)$/
                    stay = (p == "tcp" && cnt[k] >= N - 1)
                    if (odd && tries[k] == cnt[k]) { w = "[!] odd port, and no answer: something keeps knocking"; r = 0 }
                    else if (odd && stay) { w = "[!] odd port and it stayed open the whole time"; r = 0 }
                    else if (odd) { w = "[!] odd port"; r = 1 }
                    else if (stay && dp != "443" && dp != "80") w = "stayed open"
                }
                printf "%d|%-17s %-17s %-4s %-6s %d of %d   %s%s\n", r, s, d, p, dp, cnt[k], N, (me ? "(the router itself) " : ""), w
                tot++; if (r < 2) flag++
            }
            printf "9|TOTAL %d %d\n", tot + 0, flag + 0
        }' "$ts_f" | sort -t'|' -k1,1n -k2 > "$ts_f.o"
    rm -f "$ts_f"
    ts_t=$(sed -n 's/^9|TOTAL \([0-9]*\) .*/\1/p' "$ts_f.o"); ts_g=$(sed -n 's/^9|TOTAL [0-9]* \([0-9]*\)$/\1/p' "$ts_f.o")
    if [ "${ts_t:-0}" = 0 ]; then say "  Nothing inside is talking to the outside right now."
    else
        say "  FROM (inside)     TO (outside)      PORT        SEEN       "
        grep -v '^9|TOTAL' "$ts_f.o" | cut -d'|' -f2- | head -40 | sed 's/^/  /'
        [ "$ts_t" -gt 40 ] && say "  ... $((ts_t - 40)) more, not shown."
        say ""
        say "  $ts_t call(s) out, ${ts_g:-0} marked. Not marked: DNS (53), web (80, 443), time (123), DHCP."
        say "  A server that calls OUT on an odd port and stays connected is what a remote shell looks like."
        say "  A server rarely needs to call out at all. Ask: does this box have a reason to talk to that address?"
    fi
    rm -f "$ts_f.o"
}
do_talk() {
    need_root || return 1
    TALKN=${1:-6}
    case "$TALKN" in ''|*[!0-9]*) TALKN=6 ;; esac
    [ -t 0 ] && say "Watching the connections for about $((TALKN * 2)) seconds ..."
    paged talk_show
    note "looked at who is calling out"
    [ -t 0 ] || return 0
    say ""
    say "   1  Cut one OUTSIDE address off: block it both ways and end its sessions   CHANGES the firewall (asks first)"
    say "   2  End the open sessions of one address, with no block                   CHANGES: its connections drop now"
    say "   Enter  nothing"
    ask "Choice:"
    case "$ANS" in
        1) ask "  Address to cut off (Enter cancels):"; dt_a=$ANS; [ -n "$dt_a" ] || return 0
           if [ -n "$(say "$dt_a" | awk -v INS="$(inside_nets | tr '\n' ' ')" "$AWKNET"'BEGIN {n = split(INS, I, " ")} {for (k = 1; k <= n; k++) if (innet($1, I[k])) print "in"}')" ]; then
               say "  CAREFUL: $dt_a is one of YOUR boxes. Blocking it here takes its scored services down too."
               yes_ask "  Go on anyway?" || return 0
           fi
           do_block "$dt_a" ;;
        2) ask "  Address whose sessions end now (Enter cancels):"; dt_a=$ANS; [ -n "$dt_a" ] || return 0
           valid_addr "$dt_a" || { say "  \"$dt_a\" is not an address."; return 0; }
           if grep -qxF "$dt_a" "$PROT" 2>/dev/null; then say "  REFUSED: $dt_a is on the protected list (menu 7)."; return 0; fi
           conn_cut "$dt_a"
           case $? in 0) if [ "$FWK" = pf ]; then say "  The open sessions of $dt_a are ended. It can connect again: to keep it out, block it (menu 8)."
                         else say "  The router has dropped what it knew about the sessions of $dt_a. A session through a port forward or"
                              say "  an address rewrite ends at once. A plainly routed one can pick up again: to stop it, block it (menu 8)."; fi
                         note "ended the sessions of $dt_a" ;;
                      *) say "  This router has no tool to end sessions (no conntrack program). A block (menu 8) stops the address." ;; esac ;;
    esac
}
# ---------------------------------------------------------------- pf: one anchor holds what this script adds
# Protected addresses (pass first), blocked addresses (both directions) and the lockdown
# all live in one anchor called gate30. The router's own rules stay as they are.
pf_anchor() { if pfctl -sr 2>/dev/null | grep -q '^anchor "userrules/\*"'; then say "userrules/gate30"; else say gate30; fi; }
pf_hooked() { case "$(pf_anchor)" in userrules/*) return 0 ;; esac; pfctl -sr 2>/dev/null | grep -q '^anchor "gate30"'; }
pf_hook() {   # make the running rule set call the anchor. 0 = it does
    pf_hooked && return 0
    case "$PLAT" in
        opnsense)
            # OPNsense builds its rules from its configuration. A plugin file is its own way to add an anchor that stays.
            ph_f=/usr/local/etc/inc/plugins.inc.d/gate30.inc
            if [ ! -f "$ph_f" ]; then
                cat > "$ph_f" <<'PHP'
<?php
/* Added by gate30.sh: one anchor at the head of the rules. To undo: remove this file, then reload the filter. */
function gate30_firewall($fw)
{
    $fw->registerAnchor('gate30', 'fw', 0, 'head');
}
PHP
                chmod 644 "$ph_f"
                note "added $ph_f (the anchor for this script's pf rules)"
            fi
            configctl filter reload >/dev/null 2>&1
            ph_i=0; while [ "$ph_i" -lt 10 ]; do pf_hooked && break; sleep 1; ph_i=$((ph_i + 1)); done ;;
        pfsense) return 1 ;;
        *)
            [ -f /etc/pf.conf ] || return 1
            [ -f "$VAULT/pf.conf.before-gate30" ] || cp -p /etc/pf.conf "$VAULT/pf.conf.before-gate30"
            ph_t="$VAULT/.pfconf.$$"
            awk '!d && /^[ \t]*(block|pass|anchor|antispoof|match)[ \t]/ {print "anchor \"gate30\""; d = 1} {print} END {if (!d) print "anchor \"gate30\""}' /etc/pf.conf > "$ph_t"
            if pfctl -nf "$ph_t" >/dev/null 2>&1; then cat "$ph_t" > /etc/pf.conf; rm -f "$ph_t"; pfctl -f /etc/pf.conf 2>/dev/null; note "added the line anchor \"gate30\" to /etc/pf.conf (the old file is in $VAULT/pf.conf.before-gate30)"
            else rm -f "$ph_t"; return 1; fi ;;
    esac
    pf_hooked
}
svc_num() { case "$1" in ''|*[!0-9]*) awk -v n="$1" '$1 == n {split($2, a, "/"); print a[1]; exit}' /etc/services 2>/dev/null ;; *) say "$1" ;; esac; }
# pf_fwd_targets PROTO PORT : "address port" for every port forward that takes that outside port
pf_fwd_targets() {
    pfctl -sn 2>/dev/null | awk -v k="$1" '$1 == "rdr" && $0 ~ (" proto " k " ") && /->/ {
        p = ""; t = ""; tp = ""
        for (i = 1; i <= NF; i++) { if ($i == "port" && $(i + 1) == "=" && t == "") p = $(i + 2); if ($i == "->") { t = $(i + 1); if ($(i + 2) == "port") tp = $(i + 3) } }
        if (p != "" && t != "") print p, t, (tp == "" ? p : tp) }' | while read -r pt_p pt_t pt_q; do
        [ "$(svc_num "$pt_p")" = "$2" ] && say "$pt_t $(svc_num "$pt_q")"
    done
}
pf_rules() {   # the whole anchor, made new each time from this script's own lists
    pr_s=$( { cat "$PROT" 2>/dev/null; } | grep . | tr '\n' ' ')
    pr_b=$( { cat "$BLOCKS" 2>/dev/null; say "$PF_ADD"; } | grep . | grep -vxF "${PF_DROP:-none}" | sort -u | tr '\n' ' ')
    [ -n "$pr_s" ] && say "table <gate30_safe> persist { $pr_s}"
    [ -n "$pr_b" ] && say "table <gate30_bad> persist { $pr_b}"
    if [ -n "$pr_s" ]; then
        say "pass in quick from <gate30_safe> to any label \"gate30 protected\""
        say "pass out quick from any to <gate30_safe> label \"gate30 protected\""
        say "pass in quick from any to <gate30_safe> label \"gate30 protected\""
        say "pass out quick from <gate30_safe> to any label \"gate30 protected\""
    fi
    if [ -n "$pr_b" ]; then
        say "block drop quick from <gate30_bad> to any label \"gate30 blocked\""
        say "block drop quick from any to <gate30_bad> label \"gate30 blocked\""
    fi
    lock_on || return 0
    pr_o=$(lock_get OUTIF)
    if [ "${PF_MATCH:-1}" = 1 ]; then pf_lock_tagged; else pf_lock_plain; fi
}
pf_in_ports() {   # pf_in_ports PROTO WORD LIST : one rule per named port, plus the inside box each forwarded port really goes to
    for pi_t in $3; do
        case "$pi_t" in
            *@*) say "$2 in ${5}on $pr_o proto $1 from any to ${pi_t#*@} port ${pi_t%%@*}$4"
                 pf_fwd_targets "$1" "${pi_t%%@*}" | while read -r pi_a pi_q; do
                     [ "$pi_a" = "${pi_t#*@}" ] && [ "$pi_q" != "${pi_t%%@*}" ] || continue
                     case "$pi_q" in ''|*[!0-9]*) continue ;; esac
                     say "$2 in ${5}on $pr_o proto $1 from any to $pi_a port $pi_q$4"
                 done ;;
            *) say "$2 in ${5}on $pr_o proto $1 from any to any port $pi_t$4"
               # pf has already rewritten a forwarded port when the rules see it
               pf_fwd_targets "$1" "$pi_t" | while read -r pi_a pi_q; do
                   case "$pi_a" in *[!0-9.]*|'') continue ;; esac
                   case "$pi_q" in ''|*[!0-9]*) continue ;; esac
                   say "$2 in ${5}on $pr_o proto $1 from any to $pi_a port $pi_q$4"
               done ;;
        esac
    done
}
# The lockdown marks packets and drops the unmarked ones. A marked packet is not passed here:
# it goes on to the router's own rules, which still decide. So the lockdown only closes.
pf_lock_tagged() {
    say "match in on $pr_o all tag G30NO"
    pf_in_ports tcp match "$(lock_get INTCP)" " tag G30OK"
    pf_in_ports udp match "$(lock_get INUDP)" " tag G30OK"
    say "match in on $pr_o from any to (self) tag G30NO"
    [ "$(lock_get PING)" = yes ] && say "match in on $pr_o inet proto icmp all icmp-type echoreq tag G30OK"
    say "match in on $pr_o inet6 proto ipv6-icmp all tag G30OK"
    say "match in on $pr_o proto udp from any port 67 to any port 68 tag G30OK"
    say "match in on $pr_o proto udp from any port 547 to any port 546 tag G30OK"
    case " $(lock_get ROUTING) " in *" ospf "*|*" ospfv3 "*) say "match in on $pr_o proto ospf all tag G30OK" ;; esac
    case " $(lock_get ROUTING) " in *" bgp "*) say "match in on $pr_o proto tcp from any to any port 179 tag G30OK"; say "match in on $pr_o proto tcp from any port 179 to any tag G30OK" ;; esac
    case " $(lock_get ROUTING) " in *" rip "*) say "match in on $pr_o proto udp from any to any port 520 tag G30OK" ;; esac
    pr_l=$(plain_ports "$(lock_get SELFTCP)"); [ -n "$pr_l" ] && say "match in on $pr_o proto tcp from any to (self) port { $pr_l } tag G30OK"
    pr_l=$(plain_ports "$(lock_get SELFUDP)"); [ -n "$pr_l" ] && say "match in on $pr_o proto udp from any to (self) port { $pr_l } tag G30OK"
    say "block drop in quick on $pr_o tagged G30NO label \"gate30 lockdown\""
    [ "$(lock_get OUT)" = strict ] || return 0
    # what arrives from the inside is marked on the way in, and judged where it leaves by the outside
    say "match in on ! $pr_o all tag G30IN"
    say "match in on ! $pr_o proto { tcp udp } from any to any port 53 tag G30OK"
    say "match in on ! $pr_o proto udp from any to any port { 67 123 } tag G30OK"
    say "match in on ! $pr_o inet proto icmp all tag G30OK"
    say "match in on ! $pr_o inet6 proto ipv6-icmp all tag G30OK"
    pr_l=$(plain_ports "$(lock_get OUTTCP)"); [ -n "$pr_l" ] && say "match in on ! $pr_o proto tcp from any to any port { $pr_l } tag G30OK"
    pr_l=$(plain_ports "$(lock_get OUTUDP)"); [ -n "$pr_l" ] && say "match in on ! $pr_o proto udp from any to any port { $pr_l } tag G30OK"
    say "block return out quick on $pr_o tagged G30IN label \"gate30 lockdown out\""
}
# For a pf with no match rules: the named ports are passed first, the rest is dropped.
pf_lock_plain() {
    [ "$(lock_get PING)" = yes ] && say "pass in quick on $pr_o inet proto icmp all icmp-type echoreq"
    say "pass in quick on $pr_o inet6 proto ipv6-icmp all"
    say "pass in quick on $pr_o proto udp from any port 67 to any port 68"
    say "pass in quick on $pr_o proto udp from any port 547 to any port 546"
    case " $(lock_get ROUTING) " in *" ospf "*|*" ospfv3 "*) say "pass in quick on $pr_o proto ospf all" ;; esac
    case " $(lock_get ROUTING) " in *" bgp "*) say "pass in quick on $pr_o proto tcp from any to any port 179"; say "pass in quick on $pr_o proto tcp from any port 179 to any" ;; esac
    case " $(lock_get ROUTING) " in *" rip "*) say "pass in quick on $pr_o proto udp from any to any port 520" ;; esac
    pr_l=$(plain_ports "$(lock_get SELFTCP)"); [ -n "$pr_l" ] && say "pass in quick on $pr_o proto tcp from any to (self) port { $pr_l }"
    pr_l=$(plain_ports "$(lock_get SELFUDP)"); [ -n "$pr_l" ] && say "pass in quick on $pr_o proto udp from any to (self) port { $pr_l }"
    say "block drop in quick on $pr_o from any to (self) label \"gate30 lockdown\""
    pf_in_ports tcp pass "$(lock_get INTCP)" "" "quick "
    pf_in_ports udp pass "$(lock_get INUDP)" "" "quick "
    say "block drop in quick on $pr_o all label \"gate30 lockdown\""
    if [ "$(lock_get OUT)" = strict ]; then
        say "pass out quick on $pr_o proto { tcp udp } from any to any port 53"
        say "pass out quick on $pr_o proto udp from any to any port { 67 123 }"
        say "pass out quick on $pr_o inet proto icmp all"
        say "pass out quick on $pr_o inet6 proto ipv6-icmp all"
        pr_l=$(plain_ports "$(lock_get OUTTCP)"); [ -n "$pr_l" ] && say "pass out quick on $pr_o proto tcp from any to any port { $pr_l }"
        pr_l=$(plain_ports "$(lock_get OUTUDP)"); [ -n "$pr_l" ] && say "pass out quick on $pr_o proto udp from any to any port { $pr_l }"
        say "block return out quick on $pr_o all label \"gate30 lockdown out\""
    fi
}
pf_sync() {   # write the anchor and load it. 0 = in force, 1 = pf refused it, 2 = this router has no place for the anchor
    pf_hook || return 2
    ps_f="$VAULT/pf.gate30"; ps_a=$(pf_anchor)
    PF_MATCH=1; pf_rules > "$ps_f"
    if ! pfctl -a "$ps_a" -nf "$ps_f" 2> "$VAULT/.pf.err"; then
        # an older pf without match rules: the plain form
        PF_MATCH=0; pf_rules > "$ps_f"
        if ! pfctl -a "$ps_a" -nf "$ps_f" 2> "$VAULT/.pf.err"; then
            say "  pf does not accept these rules. Nothing was changed. It said:"; head -5 "$VAULT/.pf.err" | sed 's/^/    /'; rm -f "$VAULT/.pf.err"; return 1
        fi
    fi
    rm -f "$VAULT/.pf.err"
    pfctl -a "$ps_a" -f "$ps_f" 2>/dev/null || return 1
    return 0
}
# ---------------------------------------------------------------- lockdown: only what you name passes the outside
# The lockdown only CLOSES. It never opens something the router's own rules block.
# It removes itself unless you confirm.
lock_get() { sed -n "s/^$1=//p" "$LOCKF" 2>/dev/null | head -1; }
lock_on() { [ -s "$LOCKF" ]; }
lock_kind() {   # which way this router can be locked down: nft, iptables, pf or none
    case "$PLAT:$FWK" in
        *:pf) say pf ;;
        linux:nft|openwrt:nft|vyos:nft) say nft ;;
        linux:iptables|openwrt:iptables|vyos:iptables) say iptables ;;
        *) if have nft && nft list tables >/dev/null 2>&1; then say nft; elif have iptables && iptables -S >/dev/null 2>&1; then say iptables; else say none; fi ;;
    esac
}

# ---- nftables: a table of its own (inet gate30lock). The router's own rules stay as they are.
lock_nft_rules() {
    ln_o=$(lock_get OUTIF); ln_p=$(lock_get PING); ln_m=$(lock_get OUT)
    ln_s4=$(grep -v ':' "$PROT" 2>/dev/null | grep . | tr '\n' ',' | sed 's/,$//')
    ln_s6=$(grep ':' "$PROT" 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    ln_st=$(commas "$(plain_ports "$(lock_get SELFTCP)")"); ln_su=$(commas "$(plain_ports "$(lock_get SELFUDP)")")
    ln_ot=$(commas "$(plain_ports "$(lock_get OUTTCP)")"); ln_ou=$(commas "$(plain_ports "$(lock_get OUTUDP)")")
    say "table inet gate30lock {"
    if [ -n "$ln_s4" ]; then say "  set safe4 { type ipv4_addr; flags interval; auto-merge; elements = { $ln_s4 } }"; else say "  set safe4 { type ipv4_addr; flags interval; auto-merge; }"; fi
    if [ -n "$ln_s6" ]; then say "  set safe6 { type ipv6_addr; flags interval; auto-merge; elements = { $ln_s6 } }"; else say "  set safe6 { type ipv6_addr; flags interval; auto-merge; }"; fi
    say "  chain g30_self {"
    say "    type filter hook input priority -5; policy accept;"
    say "    iifname != \"$ln_o\" accept"
    say "    ct state established,related accept"
    say "    ct state untracked accept"
    say "    ip saddr @safe4 accept"
    say "    ip6 saddr @safe6 accept"
    [ "$ln_p" = yes ] && say "    icmp type echo-request accept"
    say "    meta l4proto ipv6-icmp accept"
    say "    udp sport 67 udp dport 68 accept"
    say "    udp sport 547 udp dport 546 accept"
    case " $(lock_get ROUTING) " in *" ospf "*|*" ospfv3 "*) say "    meta l4proto 89 accept" ;; esac
    case " $(lock_get ROUTING) " in *" bgp "*) say "    tcp dport 179 accept"; say "    tcp sport 179 accept" ;; esac
    case " $(lock_get ROUTING) " in *" rip "*) say "    udp dport 520 accept" ;; esac
    [ -n "$ln_st" ] && say "    tcp dport { $ln_st } accept"
    [ -n "$ln_su" ] && say "    udp dport { $ln_su } accept"
    say "    counter drop"
    say "  }"
    say "  chain g30_through {"
    say "    type filter hook forward priority -5; policy accept;"
    say "    ct state established,related accept"
    say "    ct state untracked accept"
    say "    ip saddr @safe4 accept"
    say "    ip daddr @safe4 accept"
    say "    ip6 saddr @safe6 accept"
    say "    ip6 daddr @safe6 accept"
    say "    iifname \"$ln_o\" jump g30_come_in"
    [ "$ln_m" = strict ] && say "    oifname \"$ln_o\" jump g30_go_out"
    say "  }"
    say "  chain g30_come_in {"
    [ "$ln_p" = yes ] && say "    icmp type echo-request accept"
    say "    meta l4proto ipv6-icmp accept"
    # the port is the one the OUTSIDE sees, also when the router forwards it to another port inside
    for ln_k in tcp udp; do
        if [ "$ln_k" = tcp ]; then ln_l=$(lock_get INTCP); else ln_l=$(lock_get INUDP); fi
        ln_a=''
        for ln_t in $ln_l; do
            case "$ln_t" in
                *@*) say "    ip daddr ${ln_t#*@} meta l4proto $ln_k ct original proto-dst ${ln_t%%@*} accept" ;;
                *) ln_a="$ln_a $ln_t" ;;
            esac
        done
        [ -n "$ln_a" ] && say "    meta l4proto $ln_k ct original proto-dst { $(commas $ln_a) } accept"
    done
    say "    counter drop"
    say "  }"
    if [ "$ln_m" = strict ]; then
        say "  chain g30_go_out {"
        say "    meta l4proto { tcp, udp } th dport 53 accept"
        say "    udp dport 123 accept"
        say "    icmp type echo-request accept"
        say "    meta l4proto ipv6-icmp accept"
        [ -n "$ln_ot" ] && say "    tcp dport { $ln_ot } accept"
        [ -n "$ln_ou" ] && say "    udp dport { $ln_ou } accept"
        say "    counter reject"
        say "  }"
    fi
    say "}"
}
# Some routers (VyOS) keep connection tracking switched off until one of their own rules needs it.
# The lockdown needs it on. One rule in front of their "notrack" does that; it goes away with the lockdown.
nft_notrack_chains() {
    nft -a list ruleset 2>/dev/null | awk '$1 == "table" {f = $2; t = $3; n = 0; k = 0}
        $1 == "chain" {c = $2}
        /hook (prerouting|output)/ {b[++n] = c; g[n] = 0}
        /gate30-track/ {for (i = 1; i <= n; i++) if (b[i] == c) g[i] = 1}
        /(^|[ \t])notrack([ \t;]|$)/ {k = 1}
        /^}/ {if (k) for (i = 1; i <= n; i++) print f, t, b[i], g[i]; n = 0; k = 0}'
}
nft_track_on() {
    nft_notrack_chains | while read -r nt_f nt_t nt_c nt_g; do
        [ "$nt_g" = 1 ] || nft insert rule "$nt_f" "$nt_t" "$nt_c" accept comment '"gate30-track"' 2>/dev/null
    done
}
nft_track_off() {
    nft -a list ruleset 2>/dev/null | awk '$1 == "table" {f = $2; t = $3} $1 == "chain" {c = $2} /gate30-track/ {print f, t, c, $NF}' | while read -r nt_f nt_t nt_c nt_h; do
        nft delete rule "$nt_f" "$nt_t" "$nt_c" handle "$nt_h" 2>/dev/null
    done
}
nft_track_ok() { [ -z "$(nft_notrack_chains | awk '$4 == 0')" ]; }
lock_nft_apply() {
    la_f="$VAULT/.lock.nft"
    lock_nft_rules > "$la_f"
    if ! nft -c -f "$la_f" 2> "$VAULT/.lock.err"; then say "  nftables does not accept these rules. Nothing was changed. It said:"; head -5 "$VAULT/.lock.err" | sed 's/^/    /'; rm -f "$VAULT/.lock.err"; return 1; fi
    rm -f "$VAULT/.lock.err"
    nft delete table inet gate30lock 2>/dev/null
    nft -f "$la_f" || return 1
    if ! nft_track_ok; then
        nft_track_on
        say "  This router keeps connection tracking switched off until a rule needs it. The lockdown needs it,"
        say "  so it is switched on now (one rule in front of the router's \"notrack\"; it goes away with the lockdown)."
    fi
    return 0
}

# ---- iptables: three chains of its own, entered first, for traffic that crosses the outside interface.
# A packet that is fine RETURNs to the router's own rules, so those still have their say.
lock_ipt_clear() {
    for lc_b in iptables ip6tables; do
        have "$lc_b" || continue
        lc_o=$( $lc_b -S 2>/dev/null | sed -n 's/^-A \(INPUT\|FORWARD\) \(.*-j GATE30-[A-Z]*\)$/\1 \2/p' )
        printf '%s\n' "$lc_o" | while read -r lc_c lc_r; do [ -n "$lc_c" ] && $lc_b -D "$lc_c" $lc_r 2>/dev/null; done
        for lc_c in GATE30-SELF GATE30-IN GATE30-OUT; do $lc_b -F "$lc_c" 2>/dev/null; $lc_b -X "$lc_c" 2>/dev/null; done
    done
    return 0
}
lock_ipt_apply() {
    li_o=$(lock_get OUTIF); li_p=$(lock_get PING); li_m=$(lock_get OUT)
    lock_ipt_clear
    for li_b in iptables ip6tables; do
        have "$li_b" || continue
        $li_b -S >/dev/null 2>&1 || continue
        $li_b -N GATE30-SELF || return 1; $li_b -N GATE30-IN || return 1
        if [ "$li_b" = iptables ]; then li_s=$(grep -v ':' "$PROT" 2>/dev/null | grep .); li_i='-p icmp --icmp-type echo-request'; else li_s=$(grep ':' "$PROT" 2>/dev/null); li_i='-p ipv6-icmp'; fi
        for li_c in GATE30-SELF GATE30-IN; do
            $li_b -A "$li_c" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            for li_a in $li_s; do $li_b -A "$li_c" -s "$li_a" -j RETURN; done
            if [ "$li_b" = ip6tables ] || [ "$li_p" = yes ]; then $li_b -A "$li_c" $li_i -j RETURN; fi
        done
        if [ "$li_b" = iptables ]; then $li_b -A GATE30-SELF -p udp --sport 67 --dport 68 -j RETURN; else $li_b -A GATE30-SELF -p udp --sport 547 --dport 546 -j RETURN; fi
        case " $(lock_get ROUTING) " in *" ospf "*|*" ospfv3 "*) $li_b -A GATE30-SELF -p 89 -j RETURN ;; esac
        case " $(lock_get ROUTING) " in *" bgp "*) $li_b -A GATE30-SELF -p tcp --dport 179 -j RETURN; $li_b -A GATE30-SELF -p tcp --sport 179 -j RETURN ;; esac
        case " $(lock_get ROUTING) " in *" rip "*) $li_b -A GATE30-SELF -p udp --dport 520 -j RETURN ;; esac
        for li_n in $(plain_ports "$(lock_get SELFTCP)"); do $li_b -A GATE30-SELF -p tcp --dport "$li_n" -j RETURN; done
        for li_n in $(plain_ports "$(lock_get SELFUDP)"); do $li_b -A GATE30-SELF -p udp --dport "$li_n" -j RETURN; done
        $li_b -A GATE30-SELF -j DROP
        for li_k in tcp udp; do
            if [ "$li_k" = tcp ]; then li_l=$(lock_get INTCP); else li_l=$(lock_get INUDP); fi
            for li_t in $li_l; do
                case "$li_t" in
                    *@*) [ "$li_b" = iptables ] && $li_b -A GATE30-IN -p "$li_k" -d "${li_t#*@}" -m conntrack --ctorigdstport "${li_t%%@*}" -j RETURN ;;
                    *) $li_b -A GATE30-IN -p "$li_k" -m conntrack --ctorigdstport "$li_t" -j RETURN ;;
                esac
            done
        done
        $li_b -A GATE30-IN -j DROP
        $li_b -I INPUT 1 -i "$li_o" -j GATE30-SELF || return 1
        $li_b -I FORWARD 1 -i "$li_o" -j GATE30-IN || return 1
        if [ "$li_m" = strict ]; then
            $li_b -N GATE30-OUT || return 1
            $li_b -A GATE30-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            if [ "$li_b" = iptables ]; then for li_a in $(grep -v ':' "$PROT" 2>/dev/null | grep .); do $li_b -A GATE30-OUT -d "$li_a" -j RETURN; done
            else for li_a in $(grep ':' "$PROT" 2>/dev/null); do $li_b -A GATE30-OUT -d "$li_a" -j RETURN; done; fi
            $li_b -A GATE30-OUT -p udp --dport 53 -j RETURN; $li_b -A GATE30-OUT -p tcp --dport 53 -j RETURN; $li_b -A GATE30-OUT -p udp --dport 123 -j RETURN
            $li_b -A GATE30-OUT $li_i -j RETURN
            for li_n in $(plain_ports "$(lock_get OUTTCP)"); do $li_b -A GATE30-OUT -p tcp --dport "$li_n" -j RETURN; done
            for li_n in $(plain_ports "$(lock_get OUTUDP)"); do $li_b -A GATE30-OUT -p udp --dport "$li_n" -j RETURN; done
            $li_b -A GATE30-OUT -j REJECT
            $li_b -I FORWARD 1 -o "$li_o" -j GATE30-OUT || return 1
        fi
    done
    return 0
}

lock_apply() {
    case "$(lock_kind)" in
        nft) lock_nft_apply ;;
        iptables) lock_ipt_apply ;;
        pf) pf_sync ;;
        *) return 2 ;;
    esac
}
lock_remove() {   # take the rules out; the saved answers stay unless told otherwise
    case "$(lock_kind)" in
        nft) nft delete table inet gate30lock 2>/dev/null; nft_track_off ;;
        iptables) lock_ipt_clear ;;
        pf) pf_sync >/dev/null 2>&1 ;;
    esac
    return 0
}
lock_live() {   # are the lockdown rules really in the kernel right now?
    case "$(lock_kind)" in
        nft) nft list table inet gate30lock 2>/dev/null | grep -q 'g30_come_in' && nft_track_ok ;;
        iptables) iptables -S GATE30-IN >/dev/null 2>&1 ;;
        pf) pfctl -a "$(pf_anchor)" -sr 2>/dev/null | grep -q 'gate30 lockdown' ;;
        *) return 1 ;;
    esac
}
lock_off() {
    rm -f "$LOCKF" "$LOCKF.pending"
    lock_remove
}
lock_revert() {   # undo a lockdown nobody confirmed: back to the one before it, or to none
    rm -f "$LOCKF.pending"
    if [ -s "$LOCKF.old" ]; then mv "$LOCKF.old" "$LOCKF"; lock_apply >/dev/null 2>&1
    else rm -f "$LOCKF.old"; lock_off; fi
}
lock_show() { say "  In to the router itself: tcp $(lock_get SELFTCP)  udp $(lock_get SELFUDP)"; say "  In through it:           tcp $(lock_get INTCP)  udp $(lock_get INUDP)   ping $(lock_get PING)"; say "  Out from inside boxes:   $(lock_get OUT)$( [ "$(lock_get OUT)" = strict ] && say " (DNS, time, tcp $(lock_get OUTTCP) udp $(lock_get OUTUDP))")   Outside interface: $(lock_get OUTIF)"; }
# what is coming in through the outside right now: a hint for the port list
lock_hint_in() {
    lh_o=$1
    case "$(lock_kind)" in
        pf) pfctl -ss 2>/dev/null | awk -v o="$lh_o" '$1 == o && $4 == "<-" {d = $3; n = d; sub(/.*:/, "", n); sub(/:[0-9]+$/, "", d); print $2, n, "to", d}' ;;
        *) { conntrack -L 2>/dev/null || cat /proc/net/nf_conntrack 2>/dev/null; } | awk -v INS="$(inside_nets | tr '\n' ' ') $(my_nets | awk '{sub(/\/.*/, "", $2); print $2 "/32"}' | tr '\n' ' ')" "$AWKNET"'
               BEGIN { n = split(INS, I, " ") }
               { p = ""; s = ""; d = ""; dp = ""; for (i = 1; i <= NF; i++) { if ($i == "tcp" || $i == "udp") p = $i; if (s == "" && $i ~ /^src=/) s = substr($i, 5); if (d == "" && $i ~ /^dst=/) d = substr($i, 5); if (dp == "" && $i ~ /^dport=/) dp = substr($i, 7) }
                 if (p == "" || s == "" || index(s, ":")) next
                 for (k = 1; k <= n; k++) if (innet(s, I[k])) next
                 if (s ~ /^127\./) next
                 print p, dp, "to", d }' ;;
    esac | sort | uniq -c | sort -rn | head -12 | awk '{print "    " $2 " " $3 " " $4 " " $5 "   (" $1 " connection(s) now)"}'
}
do_lockdown() {
    need_root || return 1
    dl_k=$(lock_kind)
    say "== Lockdown on $HOST: only what you name passes the outside"
    if [ "$dl_k" = none ]; then
        say "  This router has no firewall this script can add rules to (looked for pf, nftables, iptables)."
        say "  For a Cisco, Fortinet, Palo Alto, Juniper or MikroTik: menu 13 reads that device and looks for the usual"
        say "  back doors (its choice 9). A lockdown there is done with the device's own rules, by hand."
        return 0
    fi
    if lock_on; then
        if lock_live; then say "  Lockdown is ON and in force."; else say "  [!] Lockdown is saved, but it is NOT in force (a reboot or a rule reload removed it)."; fi
        lock_show
        say "   1  Turn the lockdown off      2  Put it back in force      3  Set it up again      Enter  Back"
        if [ -n "${1:-}" ]; then ANS=$1; else ask "Choice:"; fi
        case "$ANS" in
            1|off) lock_off; say "  Lockdown is off. Address blocks and protected addresses stay as they are."; note "lockdown turned off"; return 0 ;;
            2|on) if lock_apply; then say "  In force."; note "lockdown put back in force"; else say "  It could not be put back. Read the error above."; fi; return 0 ;;
            3) ;;
            *) return 0 ;;
        esac
    fi
    dl_o=$(out_if)
    say "  It works on ONE side of this router: the outside, where the game's network and the internet are."
    say "  Traffic between your own inside networks is not touched. The lockdown only CLOSES things:"
    say "  what this router's own rules block stays blocked."
    say ""
    my_nets | awk -v o="$dl_o" -v G="$(my_gw | head -1)" '{print "    " $1 "   " $2 ($1 == o ? "   <- the way out (default gateway " G ")" : "")}'
    ask "  The outside interface is ${dl_o:-UNKNOWN}. Press Enter if that is right, or type the right one:"
    [ -n "$ANS" ] && dl_o=$ANS
    if_ok "$dl_o" || { say "  There is no interface called \"$dl_o\". Nothing was changed."; return 1; }
    say "OUTIF=$dl_o" > "$VAULT/outside.txt"
    [ -s "$PROT" ] || { say ""; say "  [!] No protected address yet. The scoring engine and the people who run the game must be on that list FIRST (menu 7)."
                        yes_ask "  Go on WITHOUT a protected address?" || { say "  Nothing was changed. Do menu 7, then come back."; return 0; }; }
    say ""
    say "  PART 1 of 3: the router's own doors, seen from outside."
    say "  From outside, nobody reaches this router's SSH or web page any more, except the protected addresses."
    say "  Ports of the router itself that are open on every side now:"
    listeners | awk '$2 ~ /^(0\.0\.0\.0|\*|\[::\]|::|\[::ffff:0\.0\.0\.0\])[:.]/ || $2 ~ /^\*[:.]/ {n = $2; sub(/.*[:.]/, "", n); print "    " $1 " " n "  " $3}' | sort -u | head -14
    ask "  TCP ports of THE ROUTER that must still answer from outside (a scored VPN, for example). Enter = none:"
    dl_st=$(plain_ports "$ANS")
    ask "  UDP ports of THE ROUTER that must still answer from outside (51820 or 1194 for a VPN). Enter = none:"
    dl_su=$(plain_ports "$ANS")
    say ""
    say "  PART 2 of 3: what may come IN through the router, to the boxes behind it."
    say "  RULE: a scored port you forget goes RED. Have the packet's service list in front of you."
    say "  Type each port the way the OUTSIDE sees it. For one inside box only, write port@address, like 8080@192.168.1.10."
    dl_h=$(fw_nat | grep -iE 'dnat|redirect|rdr|destination|dest_port|src_dport' | head -10)
    [ -n "$dl_h" ] && { say "  Port forwards this router has now (a hint):"; printf '%s\n' "$dl_h" | cut -c1-110 | sed 's/^[[:space:]]*/    /'; }
    dl_h=$(lock_hint_in "$dl_o")
    [ -n "$dl_h" ] && { say "  Coming in right now (a hint, not the answer: red team's connections are in this list too):"; printf '%s\n' "$dl_h"; }
    ask "  TCP ports to let in (example: 22 80 443). Enter = none:"
    dl_it=$(through_ports "$ANS")
    ask "  UDP ports to let in (example: 53). Enter = none:"
    dl_iu=$(through_ports "$ANS")
    dl_p=yes
    ask "  Ping: many scoring engines ping the boxes, so ping stays allowed. Type no only if your lead says so (anything else keeps ping):"
    [ "$ANS" = no ] && dl_p=no
    say ""
    say "  PART 3 of 3: what the boxes behind this router may reach OUTSIDE."
    say "  Now they may reach anything. An agent on a box needs exactly that to call home."
    say "  Strict means: from inside to outside only DNS, time (NTP), ping and the protected addresses, plus the ports you name."
    say "  Every port you add is also open to an agent. With strict, updates and downloads on the inside boxes stop."
    dl_m=open; dl_ot=''; dl_ou=''
    if yes_ask "  Limit what goes OUT too (strict)?"; then
        dl_m=strict
        ask "  TCP ports that inside boxes may still reach outside (a proxy port, or 80 443). Enter = none:"
        dl_ot=$(plain_ports "$ANS")
        ask "  UDP ports that inside boxes may still reach outside. Enter = none:"
        dl_ou=$(plain_ports "$ANS")
    fi
    dl_r=$(routing_in_use)
    [ -n "$dl_r" ] && say "  This router uses a routing protocol (${dl_r% }). Its neighbours on the outside stay allowed, or routes would be lost."
    if [ -z "$dl_it$dl_iu" ] && [ ! -s "$PROT" ]; then
        say ""; say "  You named no port to let in and no protected address: NOTHING from outside would reach your boxes."
        yes_ask "  Is that really what you want?" || { say "  Nothing was changed."; return 0; }
    fi
    cp -p "$LOCKF" "$LOCKF.old" 2>/dev/null
    { say "OUTIF=$dl_o"; say "SELFTCP=$dl_st"; say "SELFUDP=$dl_su"; say "INTCP=$dl_it"; say "INUDP=$dl_iu"; say "PING=$dl_p"; say "OUT=$dl_m"; say "OUTTCP=$dl_ot"; say "OUTUDP=$dl_ou"; say "ROUTING=$dl_r"; } > "$LOCKF"
    chmod 600 "$LOCKF"
    say ""
    say "  This is what will be in force:"
    lock_show
    [ -s "$PROT" ] && say "  Always allowed, both ways: $(tr '\n' ' ' < "$PROT")"
    if ! yes_ask "  Turn the lockdown on?"; then
        rm -f "$LOCKF"; [ -f "$LOCKF.old" ] && mv "$LOCKF.old" "$LOCKF"; say "  Nothing was changed."; return 0
    fi
    dl_w=${LOCKWAIT:-120}; case "$dl_w" in ''|*[!0-9]*) dl_w=120 ;; esac
    : > "$LOCKF.pending"
    # the safety net: if nobody confirms (you got cut off, or a scored service went red), it removes itself
    ( trap '' HUP INT; sleep "$dl_w"; if [ -f "$LOCKF.pending" ]; then lock_revert; note "lockdown removed itself: nobody typed keep within $dl_w seconds"; fi ) </dev/null >/dev/null 2>&1 &
    if ! lock_apply; then say "  The lockdown could NOT be put in force. Nothing new is in force."; lock_revert; return 1; fi
    say ""
    say "  LOCKDOWN IS ON. Look at the scoreboard and check every scored service NOW."
    say "  If you type nothing, it removes itself in $dl_w seconds. That is the safety net."
    ask "  All good? Type keep to keep it (anything else removes it now):"
    if [ "$ANS" = keep ] && [ -f "$LOCKF.pending" ]; then
        rm -f "$LOCKF.pending" "$LOCKF.old"
        say "  Kept."
        case "$dl_k" in
            pf) say "  It stays through a rule reload. After a REBOOT it is gone: menu 15, choice 2 puts it back. The menu's top line reminds you." ;;
            *) say "  It is in the kernel, not in the router's saved settings. After a REBOOT it is gone: menu 15, choice 2 puts it back. The menu's top line reminds you." ;;
        esac
        note "lockdown ON: self tcp[$dl_st] udp[$dl_su], in tcp[$dl_it] udp[$dl_iu] ping $dl_p, out $dl_m tcp[$dl_ot] udp[$dl_ou], outside $dl_o"
    elif [ "$ANS" = keep ]; then
        say "  Too late: the $dl_w seconds were over and it already removed itself. Run this choice again."
    else
        if [ -s "$LOCKF.old" ]; then lock_revert; say "  Removed. The lockdown you had before is back."; else lock_revert; say "  Removed. Nothing is limited now."; fi
    fi
}
# ---------------------------------------------------------------- remote routers: known tricks in the last collect
# These checks read the text the router gave. They were written from each maker's manual.
rt_bad() { say "[!] $*"; }
r_tricks_run() {   # r_tricks_run FILE
    rt_f=$1
    rt_c="$R_DIR/.cfg"
    case "$R_TYPE" in
    ios)
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        grep -E '^enable password ' "$rt_c" >/dev/null && rt_bad "The enable password is stored the weak way. Fix:  enable secret <new password>  then  no enable password"
        rt_x=$(grep -E '^username [^ ]+ .*password ' "$rt_c" | awk '{print $2}' | tr '\n' ' '); [ -n "$rt_x" ] && rt_bad "These accounts store their password the weak way (password, not secret): $rt_x"
        rt_x=$(grep -E '^username [^ ]+ .*privilege 15' "$rt_c" | awk '{print $2}' | tr '\n' ' '); [ -n "$rt_x" ] && say "[i] Accounts with full power (privilege 15): $rt_x   Is each one yours?"
        grep -E '^ip http server' "$rt_c" >/dev/null && rt_bad "The web admin page with no encryption is ON. Fix:  no ip http server"
        grep -E '^ *transport input (.*telnet|all)' "$rt_c" >/dev/null && rt_bad "Telnet is allowed on the remote login lines. Fix:  line vty 0 15  then  transport input ssh"
        awk '/^line (vty|aux)/ {l = $0} /^ *no login/ && l != "" {print l} /^[a-z!]/ && !/^line/ {l = ""}' "$rt_c" | sort -u | while read -r rt_l; do rt_bad "A login line lets people in with NO password (no login): $rt_l. Fix:  $rt_l  then  login local"; done
        grep -E '^snmp-server community (public|private)( |$)' "$rt_c" >/dev/null && rt_bad "SNMP uses a well-known community name (public or private). Fix:  no snmp-server community <name>"
        grep -E '^snmp-server community .* RW' "$rt_c" >/dev/null && rt_bad "SNMP has WRITE access: the configuration can be changed over SNMP. Fix:  no snmp-server community <name>"
        grep -E 'permit ip any any' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "An access list line permits everything: $rt_l"; done
        grep -E '^ip nat inside source static tcp [0-9.]+ (22|23|3389|5900|5985|5986|445) ' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "Port forward to an admin door: $rt_l"; done
        grep -E '^event manager applet ' "$rt_c" | while read -r rt_l; do rt_bad "The router runs a script by itself ($rt_l). A back door hides here. Read it:  show running-config | section event manager"; done
        grep -E '^kron (occurrence|policy-list) ' "$rt_c" | head -3 | while read -r rt_l; do rt_bad "A timed job: $rt_l. Read it:  show kron schedule"; done
        grep -E '^interface Tunnel' "$rt_c" | while read -r rt_l; do rt_bad "A tunnel ($rt_l) is a road around the access lists. Is it yours?"; done
        grep -E '^ip ssh version 1' "$rt_c" >/dev/null && rt_bad "SSH version 1 is allowed. Fix:  ip ssh version 2" ;;
    asa)
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        grep -E '^telnet [0-9]' "$rt_c" | head -3 | while read -r rt_l; do rt_bad "Telnet admin access is allowed: $rt_l. Fix:  no $rt_l"; done
        grep -E '^(ssh|http) 0\.0\.0\.0 0\.0\.0\.0 ' "$rt_c" | while read -r rt_l; do rt_bad "Admin access from EVERY address: $rt_l. Fix:  no $rt_l  then allow only your own network"; done
        grep -E '^access-list .* permit ip any4? any4?( |$)' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "An access list line permits everything: $rt_l"; done
        rt_x=$(grep -E '^username [^ ]+ .*privilege 15' "$rt_c" | awk '{print $2}' | tr '\n' ' '); [ -n "$rt_x" ] && say "[i] Accounts with full power (privilege 15): $rt_x   Is each one yours?"
        grep -E '^snmp-server (community|host .* community) .*(public|private)' "$rt_c" >/dev/null && rt_bad "SNMP uses a well-known community name (public or private)."
        grep -E 'service tcp (ssh|telnet|3389|5900|5985|445) |static .* tcp .* (ssh|telnet|3389|5900) ' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "Port forward to an admin door: $rt_l"; done ;;
    fortios)
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        awk '/^config system interface/ {s = 1} s && /^end/ {s = 0} s && /^ *edit / {n = $2; a = ""; w = 0} s && /set allowaccess/ {a = $0; sub(/.*set allowaccess */, "", a)} s && /set role wan/ {w = 1}
             s && /^ *next/ { if (a ~ /telnet|(^| )http( |$)/) print "clear " n " " a; else if ((w || n ~ /wan/) && a ~ /https|ssh/) print "wan " n " " a; a = "" }' "$rt_c" | while read -r rt_k rt_n rt_l; do
            if [ "$rt_k" = clear ]; then rt_bad "Interface $rt_n lets admin in with no encryption (allowaccess: $rt_l). Fix:  config system interface ; edit $rt_n ; set allowaccess ping https ssh ; end"
            else rt_bad "The OUTSIDE interface $rt_n answers admin logins (allowaccess: $rt_l). Fix:  config system interface ; edit $rt_n ; set allowaccess ping ; end"; fi
        done
        awk '/^config system admin/ {s = 1} s && /^end/ {s = 0} s && /^ *edit / {n = $2; t = 0} s && /set trusthost/ {t = 1} s && /^ *next/ {if (!t) print n}' "$rt_c" | tr '\n' ' ' | { read -r rt_x; [ -n "$rt_x" ] && say "[i] Admins that may log in from ANY address (no trusthost): $rt_x   Is each one yours?"; }
        awk '/^config firewall policy/ {s = 1} s && /^end/ {s = 0} s && /^ *edit / {n = $2; a = 0; b = 0; c = 0; d = 0} s && /set srcaddr "all"/ {a = 1} s && /set dstaddr "all"/ {b = 1} s && /set service "ALL"/ {c = 1} s && /set action accept/ {d = 1}
             s && /^ *next/ {if (a && b && c && d) print n}' "$rt_c" | while read -r rt_n; do rt_bad "Firewall policy $rt_n accepts everything (all to all, every service). Read it:  show firewall policy $rt_n"; done
        awk '/^config firewall vip/ {s = 1} s && /^end/ {s = 0} s && /^ *edit / {n = $2} s && /set mappedport "?(22|23|3389|5900|5985|445)"?$/ {print n, $NF}' "$rt_c" | while read -r rt_n rt_l; do rt_bad "Port forward (virtual IP $rt_n) to an admin door, port $rt_l."; done
        grep -E '^config system automation-(action|stitch)' "$rt_c" >/dev/null && grep -E 'set (script|action-type cli-script)' "$rt_c" >/dev/null && rt_bad "An automation stitch runs a script by itself. A back door hides here. Read it:  show system automation-action"
        awk '/^config system snmp community/ {s = 1} s && /^end/ {s = 0} s && /set name "?(public|private)"?/ {print}' "$rt_c" | head -1 | while read -r rt_l; do rt_bad "SNMP uses a well-known community name (public or private)."; done ;;
    panos)
        r_part "$rt_f" "Security rules as they run" | awk '/\{ *$/ {n = $0; sub(/ *\{ *$/, "", n); a = 0; b = 0; c = 0; d = 0; z = ""} /^ *from / {z = $0; sub(/^ */, " ", z)} /^ *source any;/ {a = 1} /^ *destination any;/ {b = 1} /any\/any\/any\/any/ {c = 1} /^ *action allow;/ {d = 1}
            /^ *\}/ {if (a && b && c && d) print n "|" z}' | while IFS='|' read -r rt_n rt_l; do rt_bad "Security rule $rt_n allows everything (any address, any application, any service;$rt_l). Read it in the web page or:  show running security-policy"; done
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        grep -E 'disable-(telnet|http) +no' "$rt_c" | head -2 | while read -r rt_l; do rt_bad "Admin with no encryption is ON on the management port ($rt_l). Fix, in configure mode:  set deviceconfig system service disable-telnet yes  and  disable-http yes  then commit"; done
        rt_x=$(awk '/interface-management-profile/ {s = 1} s && /(ssh|https|telnet|http) +yes/ {print $1}' "$rt_c" | sort -u | tr '\n' ' ')
        [ -n "$rt_x" ] && say "[i] An interface management profile lets admin doors answer on data interfaces ($rt_x). Is one of them on the outside interface? Look:  show network profiles interface-management-profile  (configure mode)"
        say "[i] This script cannot test passwords on this device. Check by hand that admin does not still have the factory password." ;;
    junos)
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        grep -E '^set system services telnet' "$rt_c" >/dev/null && rt_bad "Telnet is ON. Fix:  delete system services telnet"
        grep -E '^set system services web-management http( |$)' "$rt_c" >/dev/null && rt_bad "The web admin page with no encryption is ON. Fix:  delete system services web-management http"
        grep -E '^set system services ftp' "$rt_c" >/dev/null && rt_bad "FTP is ON. Fix:  delete system services ftp"
        grep -E '^set system services ssh root-login allow' "$rt_c" >/dev/null && rt_bad "root may log in over SSH with a password. Fix:  set system services ssh root-login deny"
        rt_x=$(grep -E '^set system login user [^ ]+ class super-user' "$rt_c" | awk '{print $5}' | tr '\n' ' '); [ -n "$rt_x" ] && say "[i] Accounts with full power (super-user): $rt_x   Is each one yours?"
        grep -E '^set event-options (policy|event-script)' "$rt_c" | awk '{print $3, $4}' | sort -u | head -4 | while read -r rt_l; do rt_bad "The router runs something by itself (event-options $rt_l). A back door hides here. Read it:  show configuration event-options"; done
        grep -E '^set system scripts ' "$rt_c" | head -3 | while read -r rt_l; do rt_bad "A script is installed to run on the router: $rt_l"; done
        awk '/^set security policies from-zone / {k = $5 " to-zone " $7 " policy " $9; if ($0 ~ / match source-address any$/) a[k] = 1; if ($0 ~ / match destination-address any$/) b[k] = 1; if ($0 ~ / match application any$/) c[k] = 1; if ($0 ~ / then permit/) d[k] = 1; s[k] = 1}
             END {for (k in s) if (a[k] && b[k] && c[k] && d[k]) print k}' "$rt_c" | while read -r rt_l; do rt_bad "A security policy permits everything (any to any, any application): from-zone $rt_l"; done
        grep -E '^set security zones security-zone untrust .*host-inbound-traffic system-services (all|ssh|telnet|http|https)' "$rt_c" | awk '{print $NF}' | sort -u | tr '\n' ' ' | { read -r rt_x; [ -n "$rt_x" ] && rt_bad "The router's own doors answer on the untrust (outside) zone: $rt_x. Fix:  delete security zones security-zone untrust host-inbound-traffic system-services <name>"; }
        grep -E '^set snmp community (public|private) ' "$rt_c" >/dev/null && rt_bad "SNMP uses a well-known community name (public or private)." ;;
    routeros)
        r_part "$rt_f" "Admin doors: which are on and from where" | awk '$1 ~ /^[0-9]+$/ { f = ""; n = $2; if ($2 ~ /^[XID]+$/) { f = $2; n = $3 } if (f !~ /X/ && n ~ /^(telnet|ftp|www|api)$/) print n }' | while read -r rt_n; do rt_bad "The admin door $rt_n is ON, with no encryption. Fix:  /ip service disable $rt_n"; done
        r_part "$rt_f" "Timed jobs (a back door hides here)" | grep -E 'name=' | sed 's/^ *[0-9]* *//' | cut -c1-140 | head -5 | while read -r rt_l; do rt_bad "A timed job: $rt_l. Read it all:  /system scheduler print detail"; done
        r_part "$rt_f" "Scripts kept on the router" | grep -E '^ *[0-9]+ ' | cut -c1-120 | head -5 | while read -r rt_l; do rt_bad "A script is kept on the router: $rt_l. Read it:  /system script print detail"; done
        r_part "$rt_f" "Proxy and SOCKS (should be off)" | grep -E 'enabled: *yes' >/dev/null && rt_bad "The SOCKS proxy is ON: outsiders can pass their traffic through this router. Fix:  /ip socks set enabled=no"
        r_part "$rt_f" "Whole configuration (this is your backup)" > "$rt_c"
        awk '/^\/ip proxy/ {s = 1; next} /^\// {s = 0} s && /enabled=yes/ {print}' "$rt_c" | head -1 | while read -r rt_l; do rt_bad "The web proxy is ON. Fix:  /ip proxy set enabled=no"; done
        awk '/^\/ip dns static/ {s = 1; next} /^\// {s = 0} s && /^add / {print}' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "A fixed DNS answer: $rt_l. If your team did not add it, users are being sent to the wrong address."; done
        awk '/^\/ip firewall nat/ {s = 1; next} /^\// {s = 0} s && /action=dst-nat/ && /to-ports=(22|23|3389|5900|5985|445)( |$)/ {print}' "$rt_c" | head -4 | while read -r rt_l; do rt_bad "Port forward to an admin door: $(printf '%s' "$rt_l" | cut -c1-130)"; done
        grep -E '^/interface (l2tp|pptp|sstp|ovpn)-server server' -A1 "$rt_c" 2>/dev/null | grep -E 'enabled=yes' >/dev/null && rt_bad "A VPN server is ON on the router. If your team did not set it up, it is a way in. Look:  /ppp secret print"
        awk '/^\/ip firewall filter/ {s = 1; next} /^\// {s = 0} s && /chain=input/ && /action=(drop|reject)/ {f = 1} END {exit f}' "$rt_c" && rt_bad "No rule drops anything sent to the router itself (chain=input): its admin doors answer on every side." ;;
    esac
    rm -f "$rt_c"
}
r_tricks() {
    rk_f=$(cat "$R_DIR/last" 2>/dev/null); [ -s "$rk_f" ] || { say "  Nothing collected yet. Do choice 1 first."; return 0; }
    {
        say "== Known tricks in ${rk_f##*/} ($R_TYPE router $R_HOST)"
        say "   This reads the text the router gave at the last collect. Collect again (choice 1) for a fresh look."
        r_tricks_run "$rk_f" > "$R_DIR/.tk" 2>/dev/null
        rk_n=$(grep -c '^\[!\]' "$R_DIR/.tk"); rk_n=${rk_n:-0}
        cat "$R_DIR/.tk"; rm -f "$R_DIR/.tk"
        say ""
        if [ "$rk_n" = 0 ]; then say "[ok] None of the usual tricks is in the configuration text."; else say "$rk_n thing(s) to look at. If your team did it, fine. If not: write down the time, tell your lead, fix it."; fi
        say "These checks were written from the maker's manual and were not run on a real $R_TYPE device."
        say "They can miss things, and they can be wrong. Read the parts yourself too (choice 2)."
    } > "$R_DIR/.tkout"
    page "$R_DIR/.tkout"; rm -f "$R_DIR/.tkout"
    note "known tricks check on router $R_HOST"
}
# ---------------------------------------------------------------- 17 admin sessions
sess_list() {   # connections TO the router's own doors, right now: PID PROGRAM ROUTER-PORT FROM
    sl_p=" $(listeners | awk '$1 ~ /^tcp/ {n = $2; sub(/.*[:.]/, "", n); print n}' | sort -un | tr '\n' ' ')"
    if have ss; then ss -Htnp state established 2>/dev/null | awk '{l = $3; r = $4; pr = "-"; pid = "-"; if (match($0, /users:\(\("[^"]*",pid=[0-9]+/)) {x = substr($0, RSTART, RLENGTH); pr = x; sub(/users:\(\("/, "", pr); sub(/".*/, "", pr); pid = x; sub(/.*pid=/, "", pid)} print pid, pr, l, r}'
    elif have sockstat; then sockstat -46c 2>/dev/null | awk 'NR > 1 && $5 ~ /^tcp/ {print $3, $2, $6, $7}'
    else netstat -tnp 2>/dev/null | awk '/ESTABLISHED/ {x = $NF; pid = x; sub(/\/.*/, "", pid); pr = x; sub(/^[0-9]*\//, "", pr); print (pid == "" ? "-" : pid), (pr == "" ? "-" : pr), $4, $5}'; fi |
    awk -v P="$sl_p" '{ lp = $3; sub(/.*[:.]/, "", lp); if (index(P, " " lp " ") == 0) next
        r = $4; sub(/[:.][0-9]+$/, "", r); gsub(/^\[|\]$/, "", r); sub(/^::ffff:/, "", r)
        if (r ~ /^127\./ || r == "::1" || r == "*") next
        k = lp " " $4; if (k in seen) next; seen[k] = 1
        print $1, $2, lp, r }'
}
sess_show() {
    say "== Who is connected to $HOST itself right now     $(date '+%H:%M:%S')"
    ss_me=" $(my_pids | tr '\n' ' ') "
    sess_list > "$VAULT/.sess" 2>/dev/null
    if [ -s "$VAULT/.sess" ]; then
        say "   NR  PID     PROGRAM        DOOR                     FROM"
        ss_n=0
        while read -r ss_p ss_g ss_d ss_a; do
            ss_n=$((ss_n + 1)); ss_y=''
            case "$ss_me" in *" $ss_p "*) ss_y='   <- this is YOU' ;; esac
            [ -n "$SSH_CLIENT" ] && [ "${SSH_CLIENT%% *}" = "$ss_a" ] && [ "$ss_d" = 22 ] && [ -z "$ss_y" ] && ss_y='   (your address)'
            printf '   %-3s %-7s %-14s %-24s %s%s\n' "$ss_n" "$ss_p" "$ss_g" "port $ss_d $(door_name "$ss_d" | cut -d: -f1 | cut -c1-14)" "$ss_a" "$ss_y"
        done < "$VAULT/.sess"
    else say "  Nobody is connected to the router's own doors over the network right now."; fi
    if have who; then
        ss_w=$(who 2>/dev/null)
        [ -n "$ss_w" ] && { say "-- Logged in at a terminal   (by hand: who)"; printf '%s\n' "$ss_w" | sed 's/^/   /'; }
    fi
    say "-- A web page connection lasts a moment, so a logged-in web user may not be in the list. Choice 2 logs them all out."
    return 0
}
web_logout() {
    case "$PLAT" in
        openwrt) if /etc/init.d/rpcd restart >/dev/null 2>&1; then say "  Every web page (LuCI) session is ended. Log in again with the password."; note "ended every web page session"; else say "  The session service did not restart. By hand:  /etc/init.d/rpcd restart"; fi ;;
        opnsense|pfsense)
            wl_n=0
            for wl_d in "$(php -r 'echo ini_get("session.save_path");' 2>/dev/null)" /var/lib/php/sessions /var/tmp /tmp; do
                [ -n "$wl_d" ] && [ -d "$wl_d" ] || continue
                for wl_f in "$wl_d"/sess_*; do [ -f "$wl_f" ] && { rm -f "$wl_f"; wl_n=$((wl_n + 1)); }; done
            done
            say "  $wl_n web page session(s) ended. Everyone logs in again, you too."; note "ended $wl_n web page sessions" ;;
        *) say "  This router's web page keeps no login sessions that this script can end."
           say "  Change the password (menu 4). Then end the SSH connections you do not know (choice 1)." ;;
    esac
}
do_sessions() {
    need_root || return 1
    if [ "${1:-}" = weblogout ]; then web_logout; return 0; fi
    paged sess_show
    [ -t 0 ] || return 0
    say ""
    say "   1  End one connection, by its number          CHANGES: that person is cut off now"
    say "   2  Log out every web page session            CHANGES: everyone logs in again, you too"
    say "   Enter  nothing"
    say "   Ending a connection does not keep anyone out. First change the password (menu 4), then end it,"
    say "   then block the address (menu 8). Menu 15 closes the router's doors to the outside."
    ask "Choice:"
    case "$ANS" in
        1) ask "  Number (Enter cancels):"
           case "$ANS" in ''|*[!0-9]*) return 0 ;; esac
           ds_l=$(line_n "$ANS" < "$VAULT/.sess" 2>/dev/null); [ -n "$ds_l" ] || { say "  There is no number $ANS."; return 0; }
           ds_p=${ds_l%% *}; ds_r=${ds_l#* }; ds_g=${ds_r%% *}; ds_a=${ds_l##* }
           case "$ds_p" in ''|*[!0-9]*) say "  The router does not say which program holds that connection. Block the address instead (menu 8)."; return 0 ;; esac
           case " $(my_pids | tr '\n' ' ') " in *" $ds_p "*) say "  REFUSED: that is your own connection."; return 0 ;; esac
           case "$ds_g" in sshd*|dropbear|telnetd|in.telnetd|login) ;;
               *) say "  REFUSED: $ds_g serves every user of that door. Ending it would stop the door for everyone."
                  say "  For the web page use choice 2. To keep $ds_a out, block it (menu 8)."; return 0 ;; esac
           if [ -r "/proc/$ds_p/stat" ]; then ds_pp=$(sed 's/^.*) [A-Za-z] //' "/proc/$ds_p/stat" 2>/dev/null | cut -d' ' -f1); else ds_pp=$(ps -o ppid= -p "$ds_p" 2>/dev/null | tr -d ' '); fi
           if [ "$ds_pp" = 1 ]; then say "  REFUSED: pid $ds_p is the SSH service itself, not one person's connection."; return 0; fi
           yes_ask "  End the $ds_g connection from $ds_a (pid $ds_p)?" || return 0
           kill "$ds_p" 2>/dev/null; sleep 1; kill -0 "$ds_p" 2>/dev/null && kill -9 "$ds_p" 2>/dev/null
           if kill -0 "$ds_p" 2>/dev/null; then say "  It is still there. By hand:  kill -9 $ds_p"; else say "  Ended. $ds_a can connect again unless you block it (menu 8)."; note "ended the $ds_g connection from $ds_a (pid $ds_p)"; fi ;;
        2) yes_ask "  Log out every web page session on $HOST?" || return 0
           web_logout ;;
    esac
}
# ---------------------------------------------------------------- 18 SOS
sos_show() {
    say "== SOS on $HOST   $(date '+%H:%M:%S')   Breathe. Read top to bottom."
    say ""
    say "1. Is traffic passing?"
    so_o=$(out_if); so_g=$(my_gw | head -1)
    say "   Outside interface: ${so_o:-NOT FOUND}      Way out (default gateway): ${so_g:-NONE}"
    [ -n "$so_g" ] || say "   [!] There is NO default route: nothing behind this router reaches the outside. Menu 1 shows the routes."
    if [ -n "$so_g" ]; then
        case "$(uname -s)" in Linux) ping -c 1 -W 2 "$so_g" >/dev/null 2>&1 ;; *) ping -c 1 -t 2 "$so_g" >/dev/null 2>&1 ;; esac
        if [ $? = 0 ]; then say "   The gateway answers a ping: the outside cable and address work."
        else say "   [!] The gateway does not answer a ping. It may not answer pings at all. If scoring is down too, check the outside interface (menu 1)."; fi
    fi
    if [ -r /proc/sys/net/ipv4/ip_forward ]; then so_f=$(cat /proc/sys/net/ipv4/ip_forward); so_c="sysctl -w net.ipv4.ip_forward=1"
    else so_f=$(sysctl -n net.inet.ip.forwarding 2>/dev/null); so_c="sysctl net.inet.ip.forwarding=1"; fi
    [ "$so_f" = 0 ] && say "   [!] The router is NOT passing packets on (forwarding is off). Turn it on:  $so_c"
    [ "$so_f" = 1 ] && say "   Forwarding is on."
    say ""
    say "2. What this script changed here (newest last):"
    if lock_on; then if lock_live; then say "   Lockdown: ON and in force."; else say "   [!] Lockdown: saved but NOT in force."; fi; else say "   Lockdown: off."; fi
    say "   Protected: $(tr '\n' ' ' < "$PROT" 2>/dev/null)"
    say "   Blocked:   $(tr '\n' ' ' < "$BLOCKS" 2>/dev/null)"
    tail -n 5 "$NOTES" 2>/dev/null | cut -c1-150 | sed 's/^/   /'
    say ""
    say "3. Who is connected to the router itself:"
    so_s=$(sess_list 2>/dev/null | head -8)
    if [ -n "$so_s" ]; then printf '%s\n' "$so_s" | awk '{print "   pid " $1 "  " $2 "  port " $3 "  from " $4}'; else say "   nobody over the network"; fi
    say ""
    say "4. Known tricks found right now:"
    so_t=$(tricks_run 2>/dev/null | head -8)
    if [ -n "$so_t" ]; then printf '%s\n' "$so_t" | cut -c1-200 | sed 's/^/   /'; else say "   none"; fi
    say ""
    say "== What to do, in this order"
    say "  a) Scoring says a service is down but the server itself is fine: the router is in the way."
    say "     Was a rule changed here in the last minutes? Lockdown off: menu 15, choice 1. A block off: menu 9."
    say "     Is the scoring engine's address or network protected? Menu 7. The firewall as it was at the start: menu 11."
    say "  b) Somebody is in the router: change the password (menu 4), end their connection (menu 17), block their address (menu 8)."
    say "  c) The router itself is broken: put the saved configuration back (menu 11). The console works when SSH does not."
    say "  d) Tell your lead what you saw and what you did. Write it down: menu N."
}
do_sos() { need_root || return 1; paged sos_show; note "SOS screen"; }

# ---------------------------------------------------------------- 19 facts for a report
facts_out() {
    say "FACTS from $HOST ($PNAME), collected $(now_utc) UTC. Router clock: $(date)"
    say "These are facts the router shows. A person on the team writes the report."
    say "Router addresses: $(my_addrs | grep -v -E '^(127\.|::1|fe80)' | tr '\n' ' ')"
    say ""
    if [ -n "$1" ]; then
        fo_b=${1%/*}
        say "== Address $1"
        if grep -qxF "$1" "$PROT" 2>/dev/null; then say "On this script's protected list: yes"; else say "On this script's protected list: no"; fi
        if grep -qxF "$1" "$BLOCKS" 2>/dev/null; then if blocked_live "$1"; then say "Blocked by this script: yes, and in force now"; else say "Blocked by this script: on the list, NOT in force now"; fi; else say "Blocked by this script: no"; fi
        say "-- What this script wrote down about it (UTC)"
        fo_x=$(grep -F -- "$fo_b" "$NOTES" 2>/dev/null | tail -n 15); if [ -n "$fo_x" ]; then printf '%s\n' "$fo_x" | sed 's/^/  /'; else say "  nothing"; fi
        say "-- Open connections with it right now (count, protocol, from, to, port)"
        fo_x=$(conn_list 2>/dev/null | awk -v a="$fo_b" '$2 == a || $3 == a' | sort | uniq -c | sort -rn | head -20); if [ -n "$fo_x" ]; then printf '%s\n' "$fo_x" | sed 's/^/  /'; else say "  none"; fi
        say "-- Log lines with it: the first 5 and the last 25 the router still has"
        fo_l="$VAULT/.fl.$$"; { authsrc; logsrc; } 2>/dev/null | grep -F -- "$fo_b" | awk '!s[$0]++' > "$fo_l"
        fo_n=$(wc -l < "$fo_l" | tr -d ' ')
        if [ "$fo_n" = 0 ]; then say "  none in the logs this script can read"
        elif [ "$fo_n" -le 30 ]; then cut -c1-220 "$fo_l" | sed 's/^/  /'
        else head -5 "$fo_l" | cut -c1-220 | sed 's/^/  /'; say "  ... $((fo_n - 30)) lines left out ..."; tail -n 25 "$fo_l" | cut -c1-220 | sed 's/^/  /'; fi
        rm -f "$fo_l"
        say ""
    fi
    say "== Connected to the router itself right now (pid, program, port, from)"
    fo_x=$(sess_list 2>/dev/null); if [ -n "$fo_x" ]; then printf '%s\n' "$fo_x" | sed 's/^/  /'; else say "  nobody over the network"; fi
    say ""
    say "== Known tricks found right now"
    fo_x=$(tricks_run 2>/dev/null); if [ -n "$fo_x" ]; then printf '%s\n' "$fo_x"; else say "  none"; fi
    say ""
    say "== Changed since the start-of-game save"
    fo_s=$(cat "$VAULT/first" 2>/dev/null)
    if [ -n "$fo_s" ] && [ -d "$fo_s/facts" ]; then
        facts "$VAULT/.fn.$$"
        for fo_t in accounts keys rules nat routes listen startup config; do
            fo_x=$( { awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "  + " $0}' "$fo_s/facts/$fo_t.txt" "$VAULT/.fn.$$/$fo_t.txt"
                      awk 'FILENAME == ARGV[1] {a[$0] = 1; next} !($0 in a) {print "  - " $0}' "$VAULT/.fn.$$/$fo_t.txt" "$fo_s/facts/$fo_t.txt"; } 2>/dev/null | head -25 )
            [ -n "$fo_x" ] && { say "-- $fo_t (+ new, - gone)"; printf '%s\n' "$fo_x" | cut -c1-200; }
        done
        rm -rf "$VAULT/.fn.$$"
    else say "  no start-of-game save on this router (menu 2), so nothing to compare with"; fi
    say ""
    say "== Everything this script did on this router (UTC)"
    tail -n 40 "$NOTES" 2>/dev/null | sed 's/^/  /'
}
do_facts() {
    need_root || return 1
    say "== Incident facts for a report. Your team writes the report: this only collects what the router shows."
    df_a=$1
    if [ -z "$df_a" ] && [ -t 0 ]; then ask "Address the incident is about (Enter for none):"; df_a=$ANS; fi
    if [ -n "$df_a" ] && ! valid_addr "$df_a"; then say "  \"$df_a\" is not an address. Collecting without one."; df_a=''; fi
    df_f="$VAULT/facts-$(date '+%Y%m%d-%H%M%S').txt"
    facts_out "$df_a" > "$df_f" 2>/dev/null
    chmod 600 "$df_f" 2>/dev/null
    page "$df_f"
    say ""
    say "Saved: $df_f"
    say "Copy what you need from it into your own report, in your own words. Check each time against the scoring clock."
    note "collected incident facts${df_a:+ about $df_a} into $df_f"
}
menu() {
    while :; do
        say ""
        say "======================================================================"
        say "gate30 on $HOST   ($PNAME, firewall: $FWK)   $(date '+%H:%M')"
        [ -e "$VAULT/first" ] || say "[!] Nothing saved yet: do choice 2 before you change anything."
        [ -s "$PROT" ] || say "[!] No protected addresses yet: do choice 7 for the scoring engine."
        if lock_on; then if lock_live; then say "Lockdown: ON (choice 15)"; else say "[!] Lockdown is saved but NOT in force (a reboot or a reload removed it): choice 15, then 2."; fi; fi
        say "----------------------------------------------------------------------"
        say "  1  Where am I: router, addresses, way out, who is on   (read only)"
        say "  2  Start of game: save the whole configuration         (only saves copies)"
        say "  3  Hunt: what changed since the save (every 30 min)    (read only)"
        say "  4  Accounts and keys: who can log in; new password     CHANGES if you say yes"
        say "  5  Firewall: its default, the rules, port forwards     (read only)"
        say "  6  Doors: ports the router listens on, and which side  (read only)"
        say "  7  Protect an address (scoring engine), allowed first  CHANGES the firewall"
        say "  8  Block an address                                    CHANGES the firewall"
        say "  9  Unblock an address                                  CHANGES the firewall"
        say " 10  Logs: most important first, each one named          (read only)"
        say " 11  Put a saved configuration or firewall back          CHANGES (asks first)"
        say " 12  Cheat sheet: commands for THIS router, by topic     (read only)"
        say " 13  Another router over SSH: Cisco, Fortinet, Palo Alto, Juniper, MikroTik"
        say " 14  Fresh copy of this script                           CHANGES this script"
        say " 15  Lockdown: only the ports you name pass the outside  CHANGES (safety net)"
        say " 16  Who is calling out   17  Who is in the router   18  SOS   19  Report facts"
        say "  N  Write a note   O  Read the notes   V  Last result   T  Shell   Q  Quit"
        ask "Type a choice and press Enter:"
        case "$ANS" in
            1) paged do_where ;; 2) do_backup ;; 3) paged do_hunt ;; 4) do_accounts ;; 5) paged do_firewall ;; 6) paged do_doors ;;
            7) do_protect ;; 8) do_block ;; 9) do_unblock ;; 10) do_logs ;; 11) do_restore ;; 12) do_cheat ;; 13) do_remote ;; 14) do_refresh ;;
            15) do_lockdown ;; 16) do_talk ;; 17) do_sessions ;; 18) do_sos ;; 19) do_facts ;;
            n|N) do_note ;; o|O) do_notes ;; t|T) do_shell ;;
            v|V) if [ -s "$VAULT/last_screen.txt" ]; then page "$VAULT/last_screen.txt"; else say "Nothing to show yet."; fi ;;
            q|Q) return 0 ;;
            '') ;;
            *) say "Pick one of the choices in the list." ;;
        esac
    done
}
case "$0" in /*) SELF=$0 ;; *) SELF="$(pwd)/$0" ;; esac
vault_init
detect
case "${1:-menu}" in
    menu) if [ -t 0 ]; then menu; else do_where; fi ;;
    where) do_where ;;
    backup) do_backup ;;
    hunt) do_hunt ;;
    accounts) if [ -t 0 ]; then do_accounts; else need_root && accounts_show; fi ;;
    firewall) do_firewall ;;
    doors) do_doors ;;
    protect) shift; do_protect "$@" ;;
    block) shift; do_block "$@" ;;
    unblock) shift; do_unblock "$@" ;;
    logs) do_logs ;;
    restore) do_restore ;;
    cheat) do_cheat ;;
    remote) do_remote ;;
    refresh) shift; do_refresh "$1" ;;
    lockdown) shift; do_lockdown "$@" ;;
    tricks) do_tricks ;;
    talk) shift; do_talk "$1" ;;
    sessions) shift; do_sessions "$1" ;;
    sos) do_sos ;;
    facts) shift; do_facts "$1" ;;
    note) shift; do_note "$*" ;;
    notes) do_notes ;;
    shell) do_shell ;;
    *) say "Usage: sh gate30.sh [where|backup|hunt|accounts|firewall|doors|protect|block|unblock|logs|restore|cheat|remote|refresh|lockdown|talk|sessions|sos|facts|tricks|note|notes|shell]" ;;
esac
