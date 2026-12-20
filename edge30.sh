#!/bin/sh
# edge30.sh - the first 30 minutes on a router or firewall.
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
#   sh edge30.sh            the menu
#   sh edge30.sh MODE       one job: where backup hunt accounts firewall doors protect
#                           block unblock logs restore cheat remote refresh note notes shell
# Read only unless a line says CHANGES, and every change asks first.

E30_SRC='https://raw.githubusercontent.com/CryptographicChaos/first30/main/edge30.sh'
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
need_root() { [ "$(id -u 2>/dev/null)" = 0 ] && return 0; say "This needs root. Become root first (su -, or sudo sh edge30.sh), then run it again."; return 1; }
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
    awk -v w="$pg_w" '{ l = $0; while (length(l) > w) { print substr(l, 1, w); l = substr(l, w + 1) } print l }' "$1" > "$pg_f" 2>/dev/null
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
    for vi_v in "$EDGE_VAULT" /config/edge30 /root/edge30 /var/edge30 /tmp/edge30; do
        [ -n "$vi_v" ] || continue
        case "$vi_v" in /config/*) { [ -d /config ] && [ -x /opt/vyatta/bin/vyatta-op-cmd-wrapper ]; } || continue ;; esac
        if mkdir -p "$vi_v" 2>/dev/null && [ -w "$vi_v" ]; then VAULT=$vi_v; chmod 700 "$vi_v" 2>/dev/null; break; fi
    done
    [ -n "$VAULT" ] || { say "There is no folder this script can save into. Run it as root, or set EDGE_VAULT=/some/folder first."; exit 1; }
    NOTES="$VAULT/notes.txt"; PROT="$VAULT/protected.txt"; BLOCKS="$VAULT/blocked.txt"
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
cfg_users() {   # the users kept in a pfSense or OPNsense configuration file
    awk '/<user>/ {u = 1} u && /<name>/ {x = $0; gsub(/.*<name>|<\/name>.*/, "", x); n = x} u && /<scope>/ {x = $0; gsub(/.*<scope>|<\/scope>.*/, "", x); s = x} u && /<disabled>/ {d = " DISABLED"} /<\/user>/ {if (u) print "web page user: " n " (" s ")" d; u = 0; n = ""; s = ""; d = ""}' /conf/config.xml 2>/dev/null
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
fw_rules() {
    case "$PLAT" in
        pfsense|opnsense|bsd) [ "$FWK" = pf ] && pfctl -sr 2>/dev/null; [ "$FWK" = ipfw ] && ipfw list 2>/dev/null ;;
        openwrt) uci show firewall 2>/dev/null ;;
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
        openwrt) uci show firewall 2>/dev/null | grep -E '@redirect|@nat' ;;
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
            case "$pm_h" in ''|'*'|'!'|'!!'|'x'|'*LOCKED*') say "$pm_u: no password login"; continue ;; esac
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
    fw_rules > "$1/rules.txt" 2>/dev/null
    fw_nat > "$1/nat.txt" 2>/dev/null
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
    if [ -z "$hu_b" ] || [ ! -d "$hu_b/facts" ]; then say "No saved copy yet. Do the start-of-game save first (menu 2)."; return 1; fi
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
}

# ---------------------------------------------------------------- 4 accounts and keys
accounts_show() {
    say "== Who can log in to $HOST"
    say "-- Accounts with root power (uid 0). Only root (and toor on BSD) belong here.   (by hand: awk -F: '\$3 == 0' /etc/passwd)"
    awk -F: '$3 == 0 {print "  " $1}' /etc/passwd 2>/dev/null
    say "-- Accounts with a login shell"
    awk -F: '$NF !~ /(nologin|false|sync|halt|shutdown)$/ && $NF != "" {print "  " $1 "   uid " $3 "   " $NF}' /etc/passwd 2>/dev/null
    say "-- Password state (the passwords themselves are never shown)"
    pw_marks | awk '{if ($0 !~ /no password login/) {print "  " $1 " HAS a password"; n++}} END {if (!n) print "  no account has a password set (or the password file could not be read)"; print "  every other account cannot log in with a password"}'
    as_g=$(grep -E '^(wheel|sudo|admin|operator):' /etc/group 2>/dev/null)
    [ -n "$as_g" ] && { say "-- Admin groups"; printf '%s\n' "$as_g" | sed 's/^/  /'; }
    case "$PLAT" in
        pfsense|opnsense) say "-- Users of the web page (kept in /conf/config.xml)"; cfg_users | sed 's/^/  /' ;;
        vyos) say "-- Users in the router's configuration   (by hand: show configuration commands | match login)"
              vcfg | grep -E '^set system login user' | awk '{print "  " $5 "   " $6 " " $7 " " $8}' | sort -u ;;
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
    nft list table inet edge30 >/dev/null 2>&1 && return 0
    nft -f - <<'EOT'
table inet edge30 {
    set bad4 { type ipv4_addr; flags interval; }
    set bad6 { type ipv6_addr; flags interval; }
    chain pre { type filter hook prerouting priority -300; policy accept; ip saddr @bad4 drop; ip6 saddr @bad6 drop; ip daddr @bad4 drop; ip6 daddr @bad6 drop; }
    chain out { type filter hook output priority -300; policy accept; ip daddr @bad4 drop; ip6 daddr @bad6 drop; }
}
EOT
}
pf_table() {
    pt_r=$(pfctl -sr 2>/dev/null)
    for pt_t in edge30_bad snort2c virusprot sshguard sshlockout; do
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
        od_s=$(uci show firewall 2>/dev/null | sed -n "s/^firewall\.\([^.]*\)\.name='edge30-[a-z]*-[a-z]*-$1'\$/\1/p" | head -1)
        [ -n "$od_s" ] || break
        uci delete "firewall.$od_s" || break
    done
}
owrt_apply() { uci commit firewall && { /etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || fw3 reload >/dev/null 2>&1; }; }

fw_allow() {   # fw_allow ADDRESS : 0 = an allow rule is now first, 2 = this router needs it done by hand
    case "$PLAT:$FWK" in
        openwrt:*)
            owrt_drop_rules "$1"
            owrt_rule "edge30-allow-in-$1" ACCEPT "src_ip=$1" && owrt_rule "edge30-allow-fwd-$1" ACCEPT "dest=*" "src_ip=$1" && owrt_rule "edge30-allow-to-$1" ACCEPT "dest=*" "dest_ip=$1" && owrt_apply ;;
        linux:iptables)
            for fa_c in INPUT FORWARD; do ipt "$1" -C "$fa_c" -s "$1" -j ACCEPT 2>/dev/null || ipt "$1" -I "$fa_c" 1 -s "$1" -j ACCEPT || return 1; done
            for fa_c in FORWARD OUTPUT; do ipt "$1" -C "$fa_c" -d "$1" -j ACCEPT 2>/dev/null || ipt "$1" -I "$fa_c" 1 -d "$1" -j ACCEPT || return 1; done ;;
        linux:nft)
            case "$1" in *:*) fa_k=ip6; fa_x=ip ;; *) fa_k=ip; fa_x=ip6 ;; esac
            fw_unallow "$1"
            nft_bases | while read -r fa_f fa_t fa_c fa_h; do
                [ "$fa_t" = edge30 ] && continue; [ "$fa_f" = "$fa_x" ] && continue
                case "$fa_f" in ip|ip6|inet) ;; *) continue ;; esac
                case "$fa_h" in
                    input) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k saddr "$1" accept comment '"edge30-protect"' ;;
                    forward) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k saddr "$1" accept comment '"edge30-protect"'; nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k daddr "$1" accept comment '"edge30-protect"' ;;
                    output) nft insert rule "$fa_f" "$fa_t" "$fa_c" $fa_k daddr "$1" accept comment '"edge30-protect"' ;;
                esac
            done
            nft list ruleset 2>/dev/null | grep 'edge30-protect' | grep -qF "$1" || return 3 ;;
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
                nft -a list chain "$fu_f" "$fu_t" "$fu_c" 2>/dev/null | awk -v a="$1" '/edge30-protect/ {for (i = 1; i < NF; i++) if ($i == a) {print $NF; break}}' | while read -r fu_n; do nft delete rule "$fu_f" "$fu_t" "$fu_c" handle "$fu_n"; done
            done ;;
    esac
    return 0
}
fw_block() {   # fw_block ADDRESS : 0 = blocked now, 1 = failed, 2 = no way this script trusts on this router
    case "$PLAT:$FWK" in
        openwrt:*)
            owrt_rule "edge30-block-in-$1" DROP "src_ip=$1" && owrt_rule "edge30-block-fwd-$1" DROP "dest=*" "src_ip=$1" && owrt_rule "edge30-block-to-$1" DROP "dest=*" "dest_ip=$1" && owrt_apply || return 1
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
            fb_t=$(pf_table) || return 2
            pfctl -t "$fb_t" -T add "$1" >/dev/null 2>&1 || return 1
            pfctl -k "$1" >/dev/null 2>&1; pfctl -k 0.0.0.0/0 -k "$1" >/dev/null 2>&1
            return 0 ;;
        linux:iptables)
            ipt "$1" -I INPUT 1 -s "$1" -j DROP && ipt "$1" -I FORWARD 1 -s "$1" -j DROP && ipt "$1" -I FORWARD 1 -d "$1" -j DROP && ipt "$1" -I OUTPUT 1 -d "$1" -j DROP || return 1
            have conntrack && { conntrack -D -s "$1" >/dev/null 2>&1; conntrack -D -d "$1" >/dev/null 2>&1; }
            return 0 ;;
        linux:nft)
            nft_set_up || return 1
            case "$1" in *:*) nft add element inet edge30 bad6 "{ $1 }" ;; *) nft add element inet edge30 bad4 "{ $1 }" ;; esac ;;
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
        *:pf) for fb_t in edge30_bad snort2c virusprot sshguard sshlockout; do pfctl -t "$fb_t" -T delete "$1" >/dev/null 2>&1; done; return 0 ;;
        linux:iptables)
            ipt "$1" -D INPUT -s "$1" -j DROP 2>/dev/null; ipt "$1" -D FORWARD -s "$1" -j DROP 2>/dev/null
            ipt "$1" -D FORWARD -d "$1" -j DROP 2>/dev/null; ipt "$1" -D OUTPUT -d "$1" -j DROP 2>/dev/null; return 0 ;;
        linux:nft) case "$1" in *:*) nft delete element inet edge30 bad6 "{ $1 }" 2>/dev/null ;; *) nft delete element inet edge30 bad4 "{ $1 }" 2>/dev/null ;; esac; return 0 ;;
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
            say "      table <edge30_bad> persist"
            say "      block drop quick from <edge30_bad>"
            say "      block drop quick to <edge30_bad>"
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
        linux:nft) say "  This is live now, in a table of its own (inet edge30). It is gone after a reboot." ;;
        openwrt:*) say "  It is in the router's own settings (uci), so it survives a reboot." ;;
        vyos:*) say "  It is committed, so it works now. It survives a reboot only after:  configure ; save ; exit" ;;
        *:pf) say "  It is in a table in memory. It survives a rule reload, but not a reboot." ;;
    esac
}
do_protect() {
    need_root || return 1
    say "== Protect an address: the scoring engine, the black team box, your own jump box"
    say "   A protected address is never blocked by this script, and is allowed first where the script can add the rule."
    [ -s "$PROT" ] && say "   Protected now: $(tr '\n' ' ' < "$PROT")"
    dp_l=$*
    if [ -z "$dp_l" ]; then ask "Address to protect, from the packet (Enter cancels):"; dp_l=$ANS; fi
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
               say "  Blocked: $db_a.   Undo: menu 9, or  sh edge30.sh unblock $db_a"
               case "$PLAT" in vyos) say "  How: a blackhole route. The router throws away everything sent TO that address, so nothing it starts gets an answer." ;; esac
               [ "$FWK" = pf ] && say "  How: added to the pf table $(pf_table), which the rules already block, and its open connections were cut."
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
        { say "PS1='[edge30 shell: type exit to go back] \\w # '"; [ -n "$1" ] && say "history -s -- \"\$(cat '$ds_h')\""; } > "$ds_rc"
        "$ds_sh" --noprofile --rcfile "$ds_rc" -i
    elif [ -n "$1" ]; then HISTFILE="$ds_h" PS1='[edge30 shell: type exit to go back] # ' "$ds_sh" -i
    else PS1='[edge30 shell: type exit to go back] # ' "$ds_sh" -i; fi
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
    cl 1 any "sh edge30.sh where" "this script: the same in one screen"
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
    cl 3 bsd "pfctl -f /etc/pf.conf" "load the rule file"
    cl 3 vyos "show firewall" "the firewall rules and their counters"
    cl 3 vyos "show nat destination rules" "port forwards from outside to inside"
    cl 3 vyos "show configuration commands | match 'firewall|nat'" "the same as the commands that made them"
    cl 3 vyos "compare" "in configure mode: what you changed but did not commit yet"
    cl 3 vyos "commit-confirm 5" "in configure mode: commit, and undo by itself in 5 minutes unless you type confirm. Use it for risky changes"
    cl 3 any "sh edge30.sh block <bad address>" "this script: block it the way this router does it"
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
    cl 5 any "sh edge30.sh logs" "this script: the important logs, most important first, each one named"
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
    cl 6 any "sh edge30.sh backup" "this script: save it all the right way for this router"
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
    if [ ! -t 0 ]; then say "The cheat sheet needs a keyboard: sh edge30.sh cheat"; return 0; fi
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
    rf_u=${1:-$E30_SRC}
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
        if [ -z "$rf_ok" ]; then rm -f "$rf_n" "$rf_n.err"; say "  Nothing changed. By hand, from a box that has a good copy:   scp edge30.sh root@<this router>:$SELF"; return 1; fi
    fi
    rm -f "$rf_n.err"
    if ! head -1 "$rf_n" | grep -q '^#!/bin/sh' || ! grep -q 'edge30.sh - the first 30 minutes on a router' "$rf_n" || [ "$(wc -l < "$rf_n")" -lt 300 ] || ! sh -n "$rf_n" 2>/dev/null; then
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
        fortios:block) say "config router static"; say "edit 0"; say "set dst $rc_a 255.255.255.255"; say "set blackhole enable"; say "set comment edge30"; say "next"; say "end" ;;
        panos:block) say "configure"; say "set address edge30-bad-$rc_a ip-netmask $rc_a/32"
            say "set rulebase security rules edge30-block-$rc_a from any to any source edge30-bad-$rc_a destination any application any service any action deny"
            say "move rulebase security rules edge30-block-$rc_a top"; say "commit"; say "exit" ;;
        panos:unblock) say "configure"; say "delete rulebase security rules edge30-block-$rc_a"; say "delete address edge30-bad-$rc_a"; say "commit"; say "exit" ;;
        junos:block) say "configure"; say "set routing-options static route $rc_a/32 discard"; say "commit comment edge30-block"; say "exit" ;;
        junos:unblock) say "configure"; say "delete routing-options static route $rc_a/32"; say "commit comment edge30-unblock"; say "exit" ;;
        routeros:block) say "/ip firewall address-list add list=edge30-bad address=$rc_a comment=edge30"
            say ':if ([:len [/ip firewall raw find comment="edge30-in"]] = 0) do={/ip firewall raw add chain=prerouting src-address-list=edge30-bad action=drop comment="edge30-in"}'
            say ':if ([:len [/ip firewall raw find comment="edge30-out"]] = 0) do={/ip firewall raw add chain=prerouting dst-address-list=edge30-bad action=drop comment="edge30-out"}' ;;
        routeros:unblock) say "/ip firewall address-list remove [find list=edge30-bad address=$rc_a]" ;;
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
            [ "$R_TYPE" = routeros ] && say ":put \"=====E30 $rr_l\""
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
             {if (k < n && index($0, cmd[k + 1]) > 0 && length($0) < length(cmd[k + 1]) + 70) {k++; print "=====E30 " lab[k]; next} print}' "$1" "$2.all" > "$2"
        rm -f "$2.all"
    fi
    grep -qiE 'invalid input|unknown command|syntax error|not authorized|permission denied|command not found|bad command' "$2" 2>/dev/null &&
        say "  [!] The router refused some commands. If it says not allowed: log in with an admin account (on Cisco: one that lands in enable mode)."
    return 0
}
r_part() { awk -v l="=====E30 $2" '$0 == l {p = 1; next} /^=====E30 / {p = 0} p' "$1"; }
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
        grep '^=====E30 ' "$rs_f" | sed 's/^=====E30 //' | awk '{print "   " NR "  " $0}'
        ask "Number to read a part, A for the whole file, Enter to go back:"
        case "$ANS" in
            '') return 0 ;;
            a|A) page "$rs_f" ;;
            *[!0-9]*) ;;
            *) rs_l=$(grep '^=====E30 ' "$rs_f" | sed 's/^=====E30 //' | line_n "$ANS" 2>/dev/null)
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
            fortios:unblock) say "  On FortiOS find the route's number first:   show router static   (look for the comment edge30)"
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
        say "   Enter  back"
        ask "Choice:"
        case "$ANS" in
            '') return 0 ;;
            1) r_collect ;; 2) r_show ;; 3) r_hunt ;; 4) r_logshow ;;
            5) r_do block ;; 6) r_do unblock ;; 7) r_do save ;; 8) r_cheat ;;
            *) say "  Pick one of the numbers." ;;
        esac
        [ -t 0 ] || return 0
    done
}

# ---------------------------------------------------------------- notes, menu, start
do_note() { dn_t=$*; if [ -z "$dn_t" ]; then ask "Type the note (what you did, and why):"; dn_t=$ANS; fi; [ -n "$dn_t" ] && { note "NOTE: $dn_t"; say "  Written down."; }; }
do_notes() { if [ -s "$NOTES" ]; then page "$NOTES"; else say "No notes yet."; fi; }
menu() {
    while :; do
        say ""
        say "======================================================================"
        say "edge30 on $HOST   ($PNAME, firewall: $FWK)   $(date '+%H:%M')"
        [ -e "$VAULT/first" ] || say "[!] Nothing saved yet: do choice 2 before you change anything."
        [ -s "$PROT" ] || say "[!] No protected addresses yet: do choice 7 for the scoring engine."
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
        say "  N  Write a note   O  Read the notes   V  Last result   T  Shell   Q  Quit"
        ask "Type a choice and press Enter:"
        case "$ANS" in
            1) paged do_where ;; 2) do_backup ;; 3) paged do_hunt ;; 4) do_accounts ;; 5) paged do_firewall ;; 6) paged do_doors ;;
            7) do_protect ;; 8) do_block ;; 9) do_unblock ;; 10) do_logs ;; 11) do_restore ;; 12) do_cheat ;; 13) do_remote ;; 14) do_refresh ;;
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
    note) shift; do_note "$*" ;;
    notes) do_notes ;;
    shell) do_shell ;;
    *) say "Usage: sh edge30.sh [where|backup|hunt|accounts|firewall|doors|protect|block|unblock|logs|restore|cheat|remote|refresh|note|notes|shell]" ;;
esac
