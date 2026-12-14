#!/bin/bash
out=$1; mkdir -p "$out"; out=$(cd "$out" && pwd); W=$PWD; sumf="$out/_summary.txt"
R() { n=$1; a=$2; shift 2; python3 "$W/t/ptyrun.py" "$a" "$@" > "$out/$n.txt" 2>&1; }
note() { echo "$*" >> "$sumf"; }
check() { if [ "$2" = 1 ]; then note "PASS  $1"; else note "FAIL  $1"; fi; }
has() { grep -qE "$1" "$2" 2>/dev/null && echo 1 || echo 0; }
hasnt() { grep -qE "$1" "$2" 2>/dev/null && echo 0 || echo 1; }
badpat='not found|syntax error|unexpected|bad substitution|unbound variable|[Ii]llegal option|invalid option|unrecognized option|Usage: |No such file|cannot open'
scan() { for f in "$out"/$1_*.txt; do c=$(grep -cE "$badpat" "$f"); [ "$c" -gt 0 ] && { note "      $(basename "$f"): $c suspect lines"; grep -E "$badpat" "$f" | head -3 | cut -c1-170 | sed 's/^/          /' >> "$sumf"; }; done; }
export PTY_IDLE=12 PTY_MAX=150
SRC=https://raw.githubusercontent.com/CryptographicChaos/first30/tests/edge30.sh
KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlantedKeyForTheHuntTestOnlyNotARealKey000 planted@test'

# rt TAG IMAGE RUN-CMD SETUP DUMP PLANT RESTORE-CHECK
rt() {
    tag=$1; img=$2
    note "=== $tag ($img)"
    if ! docker run -d --privileged --name "$tag" -v "$W":/w:ro "$img" $3 > "$out/${tag}_start.txt" 2>&1; then note "FAIL  could not start $img"; tail -2 "$out/${tag}_start.txt" >> "$sumf"; return; fi
    sleep "${8:-2}"
    X() { docker exec "$tag" sh -c "$1"; }
    E="docker exec -it $tag sh /w/edge30.sh"
    X "$4" > "$out/${tag}_setup.txt" 2>&1
    X 'for s in sh ash dash bash; do command -v $s >/dev/null 2>&1 && $s -n /w/edge30.sh && echo "$s -n ok"; done' > "$out/${tag}_syntax.txt" 2>&1
    check "$tag: the script parses with this router's own shell ($(grep -c 'n ok' "$out/${tag}_syntax.txt"))" "$(has 'n ok' "$out/${tag}_syntax.txt")"
    for m in where firewall doors; do R ${tag}_$m "" $E $m; done
    note "      $(grep -m1 'kind of device' "$out/${tag}_where.txt" | cut -c1-150)"
    R ${tag}_backup "" $E backup
    check "$tag: the start-of-game save made a copy" "$(X 'ls -d /root/edge30/snap-*/facts >/dev/null 2>&1' && echo 1 || echo 0)"
    R ${tag}_hunt0 "" $E hunt
    check "$tag: hunt right after the save says nothing changed" "$(has 'Nothing changed' "$out/${tag}_hunt0.txt")"
    R ${tag}_protect "" $E protect 198.51.100.9
    R ${tag}_block "yes" $E block 203.0.113.77
    R ${tag}_blockprot "yes" $E block 198.51.100.9
    check "$tag: blocking the protected address is refused" "$(has 'REFUSED' "$out/${tag}_blockprot.txt")"
    X "$5" > "$out/${tag}_fw_blocked.txt" 2>&1
    check "$tag: the blocked address is in the router's firewall" "$(has '203\.0\.113\.77' "$out/${tag}_fw_blocked.txt")"
    check "$tag: the protected address has an allow rule" "$(has '198\.51\.100\.9' "$out/${tag}_fw_blocked.txt")"
    X "$6" > "$out/${tag}_plant.txt" 2>&1
    R ${tag}_hunt1 "" $E hunt
    check "$tag: hunt sees the planted account" "$(has 'Accounts and passwords: CHANGED' "$out/${tag}_hunt1.txt")"
    check "$tag: hunt sees the planted SSH key" "$(has 'SSH keys.*CHANGED' "$out/${tag}_hunt1.txt")"
    check "$tag: hunt sees the planted port forward" "$(has '(Port forwards and address rewrites|Firewall rules): CHANGED' "$out/${tag}_hunt1.txt")"
    R ${tag}_unblock0 "0|" $E unblock
    X "$5" > "$out/${tag}_fw_after0.txt" 2>&1
    check "$tag: typing 0 at the unblock list unblocks nothing" "$([ "$(has 'There is no number 0' "$out/${tag}_unblock0.txt")" = 1 ] && [ "$(has '203\.0\.113\.77' "$out/${tag}_fw_after0.txt")" = 1 ] && echo 1 || echo 0)"
    R ${tag}_unblock "" $E unblock 203.0.113.77
    X "$5" > "$out/${tag}_fw_unblocked.txt" 2>&1
    check "$tag: unblock took the address out again" "$(hasnt '203\.0\.113\.77' "$out/${tag}_fw_unblocked.txt")"
    R ${tag}_logs "A|q|" $E logs
    check "$tag: logs lists named logs" "$(has '\([0-9]+ lines\)' "$out/${tag}_logs.txt")"
    R ${tag}_accounts "" $E accounts
    R ${tag}_pager "||||||||" docker exec -it "$tag" sh /w/t/pg.sh /w/edge30.sh
    check "$tag: the screen-at-a-time reader never shows more than a screen, and loses nothing" "$(awk '/^-- line [0-9]+ of/ { if (rows > worst) worst = rows; rows = 0; s++; next } /^-- end --/ { if (rows > worst) worst = rows; next } /^RC=0 left=0/ { rc = 1; next } { rows++; if (length($0) > 79) wide = 1; if ($0 ~ /^line [0-9]+ /) n++ } END { print (s >= 4 && worst <= 22 && !wide && rc && n == 60) ? 1 : 0 }' "$out/${tag}_pager.txt")"
    R ${tag}_menu "10|0||q" docker exec -it "$tag" sh /w/edge30.sh
    check "$tag: the menu fits 80 columns, and 0 in the logs list is refused" "$(awk '/^Type a choice and press Enter:/ { past = 1 } !past && (/^ {1,2}[0-9]{1,2}  [A-Z]/ || /^  N  Write/) { if (length($0) > 79) b = 1 } /^sed: |^awk: / { b = 1 } /^ 14  Fresh copy/ { m = 1 } /\([0-9]+ lines\)/ { lg = 1 } /There is no number 0/ { z = 1 } END { print (m && !b && (!lg || z)) ? 1 : 0 }' "$out/${tag}_menu.txt")"
    R ${tag}_paged "5||||||||||q" docker exec -it "$tag" sh /w/edge30.sh
    pgr=$(awk '/^Type a choice and press Enter:/ { if (!fin) { rows = 0; on = 1 } next } /^-- line [0-9]+ of [0-9]+/ { if (rows > worst) worst = rows; rows = 0; seen = 1; next } /^-- end --/ { if (rows > worst) worst = rows; on = 0; fin = 1; next } on { rows++; if (seen && length($0) > 79) wide = 1 } END { print (!seen) ? "not needed" : ((worst <= 22 && !wide) ? "ok" : "BAD rows=" worst " wide=" wide) }' "$out/${tag}_paged.txt")
    check "$tag: long output is shown one full screen at a time, wide lines counted ($pgr)" "$([ "$pgr" = ok ] || [ "$pgr" = "not needed" ] && echo 1 || echo 0)"
    R ${tag}_cheat "3||" $E cheat
    check "$tag: the cheat sheet lists firewall commands for this router" "$(has '^  [0-9]+  ' "$out/${tag}_cheat.txt")"
    R ${tag}_restore "1|yes" $E restore
    X "$5" > "$out/${tag}_fw_restored.txt" 2>&1
    check "$tag: putting the first saved copy back removed the planted port forward" "$(hasnt '2222' "$out/${tag}_fw_restored.txt")"
    X 'cp /w/edge30.sh /root/e.sh'; h0=$(X 'cksum < /root/e.sh')
    X 'echo "# changed by someone" >> /root/e.sh'
    R ${tag}_refresh "yes|yes|yes" docker exec -it "$tag" sh /root/e.sh refresh "$SRC"
    check "$tag: fresh copy replaced a changed script with the clean one" "$([ "$(X 'cksum < /root/e.sh')" = "$h0" ] && echo 1 || echo 0)"
    scan "$tag"
    docker rm -f "$tag" >/dev/null 2>&1
}
PLANT_L="(useradd f30bad 2>/dev/null || adduser -D f30bad); mkdir -p /root/.ssh; echo '$KEY' >> /root/.ssh/authorized_keys"
rt alpine-iptables alpine:3.22 'sleep 7200' \
   'apk add --no-cache iptables curl >/dev/null 2>&1; iptables -P FORWARD DROP; iptables -A FORWARD -p tcp --dport 80 -j ACCEPT; iptables -t nat -A POSTROUTING -j MASQUERADE' \
   'iptables -S; iptables -t nat -S' \
   "$PLANT_L; iptables -t nat -A PREROUTING -p tcp --dport 2222 -j DNAT --to-destination 10.0.0.9:22"
rt alpine-nft alpine:3.22 'sleep 7200' \
   'apk add --no-cache nftables curl >/dev/null 2>&1; nft -f /w/t/nftsetup.nft' \
   'nft list ruleset' \
   "$PLANT_L; nft add rule ip nat prerouting tcp dport 2222 dnat to 10.0.0.9:22"
rt debian-iptables debian:12 'sleep 7200' \
   'apt-get update >/dev/null 2>&1; apt-get install -y iptables iproute2 procps curl >/dev/null 2>&1; iptables -P FORWARD DROP; iptables -t nat -A POSTROUTING -j MASQUERADE' \
   'iptables -S; iptables -t nat -S' \
   "$PLANT_L; iptables -t nat -A PREROUTING -p tcp --dport 2222 -j DNAT --to-destination 10.0.0.9:22"
OW=openwrt/rootfs:latest; docker pull -q "$OW" >/dev/null 2>&1 || OW=openwrt/rootfs:x86_64
rt openwrt "$OW" '/sbin/init' 'true' \
   'uci show firewall; echo ---live---; nft list ruleset 2>/dev/null | grep -E "203.0.113.77|198.51.100.9" | head -4' \
   "echo 'f30bad:x:0:0::/root:/bin/ash' >> /etc/passwd; mkdir -p /etc/dropbear; echo '$KEY' >> /etc/dropbear/authorized_keys; uci add firewall redirect >/dev/null; uci set firewall.@redirect[-1].name=planted; uci set firewall.@redirect[-1].src=wan; uci set firewall.@redirect[-1].src_dport=2222; uci set firewall.@redirect[-1].dest=lan; uci set firewall.@redirect[-1].dest_ip=192.168.1.9; uci set firewall.@redirect[-1].dest_port=22; uci set firewall.@redirect[-1].target=DNAT; uci commit firewall" \
   '' 25
note "      openwrt live rules after block: $(sed -n '/---live---/,$p' "$out/openwrt_fw_blocked.txt" | tr '\n' ' ' | cut -c1-200)"

# ---- VyOS: a container made from the rolling ISO, the way the VyOS documentation describes
vy() {
    note "=== vyos (container made from the VyOS rolling ISO)"
    url=$(curl -fsSL -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/repos/vyos/vyos-nightly-build/releases/latest 2>/dev/null | grep -o 'https://[^"]*amd64\.iso"' | head -1 | tr -d '"')
    [ -n "$url" ] || { note "NOT RUN  vyos: the ISO address could not be found"; return; }
    curl -fsSL -o /tmp/vyos.iso "$url" || { note "NOT RUN  vyos: the ISO could not be downloaded"; return; }
    sudo apt-get install -y squashfs-tools >/dev/null 2>&1
    sudo mkdir -p /tmp/vyiso /tmp/vyroot && sudo mount -o loop,ro /tmp/vyos.iso /tmp/vyiso || { note "NOT RUN  vyos: the ISO could not be opened"; return; }
    sudo unsquashfs -f -d /tmp/vyroot /tmp/vyiso/live/filesystem.squashfs >/dev/null 2>&1
    sudo tar -C /tmp/vyroot -c . | docker import - vyos:test >/dev/null 2>&1 || { note "NOT RUN  vyos: the image could not be made"; return; }
    docker run -d --name vyos --privileged -v /lib/modules:/lib/modules:ro -v "$W":/w:ro vyos:test /sbin/init > "$out/vyos_start.txt" 2>&1 || { note "NOT RUN  vyos: the container did not start"; return; }
    ok=0; for i in $(seq 1 48); do [ "$(docker exec vyos systemctl is-active vyos-router 2>/dev/null)" = active ] && docker exec vyos test -s /config/config.boot && { ok=1; break; }; sleep 5; done
    sleep 10
    {
        echo "router service: $(docker exec vyos systemctl is-active vyos-router 2>&1)   system: $(docker exec vyos systemctl is-system-running 2>&1)"
        echo "A op wrapper as root: $(docker exec vyos /opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration commands 2>&1 | head -1 | cut -c1-110)"
        echo "B showCfg --show-commands: $(docker exec vyos sh -c 'cli-shell-api showCfg --show-active-only --show-commands 2>&1 | head -1' | cut -c1-110)"
        echo "C config.boot + vyos-config-to-commands: $(docker exec vyos sh -c 'vyos-config-to-commands < /config/config.boot 2>&1 | head -1' | cut -c1-110)"
        echo "D what the script got: $(docker exec vyos sh -c "sed -n '/^vop()/,/^cfg_users()/p' /w/edge30.sh > /tmp/v.sh; sed -i '\$d' /tmp/v.sh; . /tmp/v.sh; have() { command -v \"\$1\" >/dev/null 2>&1; }; vcfg | head -1" 2>&1 | cut -c1-110)"
        echo "E show version as root in vbash: $(docker exec vyos /bin/vbash -ic 'show version' 2>&1 | head -1 | cut -c1-110)"
    } > "$out/vyos_diag.txt" 2>&1
    sed 's/^/      /' "$out/vyos_diag.txt" >> "$sumf"
    note "      vyos ready: $ok   $(basename "$url")"
    [ "$ok" = 1 ] || { docker logs vyos 2>&1 | tail -5 > "$out/vyos_boot.txt"; note "NOT RUN  vyos: the router inside the container never finished starting"; return; }
    E="docker exec -it vyos sh /w/edge30.sh"
    VC() { docker exec vyos sh -c 'ip route show type blackhole; cli-shell-api showCfg --show-active-only --show-commands 2>&1 | grep blackhole'; }
    for m in where firewall doors accounts; do R vyos_$m "" $E $m; done
    note "      $(grep -m1 'kind of device' "$out/vyos_where.txt" | cut -c1-150)"
    check "vyos: recognised as VyOS" "$(has 'kind of device: vyos' "$out/vyos_where.txt")"
    R vyos_backup "" $E backup
    check "vyos: the save holds the configuration as set commands" "$(docker exec vyos sh -c 'grep -q "^set " /config/edge30/snap-*/config-commands.txt' && echo 1 || echo 0)"
    tail -6 "$out/vyos_backup.txt" | cut -c1-160 | sed 's/^/      /' >> "$sumf"
    R vyos_hunt0 "" $E hunt
    check "vyos: hunt right after the save says nothing changed" "$(has 'Nothing changed' "$out/vyos_hunt0.txt")"
    for try in 1 2 3 4 5 6; do R vyos_block "yes" $E block 203.0.113.77; grep -q 'Blocked: 203' "$out/vyos_block.txt" && break; sleep 30; done
    note "      block tries needed: $try"
    tail -8 "$out/vyos_block.txt" | cut -c1-170 | sed 's/^/      /' >> "$sumf"
    VC > "$out/vyos_cfg_blocked.txt"
    check "vyos: block committed a blackhole route (seen in the router's own route table)" "$(has 'blackhole 203\.0\.113\.77' "$out/vyos_cfg_blocked.txt")"
    check "vyos: the script only says Blocked when the route is really there" "$([ "$(has 'Blocked: 203' "$out/vyos_block.txt")" = "$(has 'blackhole 203\.0\.113\.77' "$out/vyos_cfg_blocked.txt")" ] && echo 1 || echo 0)"
    R vyos_hunt1 "" $E hunt
    R vyos_unblock "" $E unblock 203.0.113.77
    VC > "$out/vyos_cfg_unblocked.txt"
    check "vyos: unblock removed it" "$(hasnt '203\.0\.113\.77' "$out/vyos_cfg_unblocked.txt")"
    R vyos_logs "A|q|" $E logs
    check "vyos: logs lists named logs" "$(has '\([0-9]+ lines\)' "$out/vyos_logs.txt")"
    R vyos_cheat "3||" $E cheat
    docker exec vyos sh -c '/bin/vbash -ic "show version" 2>&1 | head -3' > "$out/vyos_vbash_show.txt" 2>&1
    scan vyos
    docker rm -f vyos >/dev/null 2>&1
}
vy

# ---- MikroTik RouterOS: the free CHR image in a virtual machine, reached over SSH like a real one
ros() {
    note "=== routeros (MikroTik CHR in a virtual machine, over SSH)"
    v=$(curl -fsSL https://upgrade.mikrotik.com/routeros/NEWESTa7.stable 2>/dev/null | awk '{print $1}')
    [ -n "$v" ] || { note "NOT RUN  routeros: the newest version could not be looked up"; return; }
    curl -fsSL -o /tmp/chr.zip "https://download.mikrotik.com/routeros/$v/chr-$v.img.zip" || { note "NOT RUN  routeros: the image could not be downloaded"; return; }
    (cd /tmp && unzip -o -q chr.zip) || { note "NOT RUN  routeros: the image could not be unpacked"; return; }
    sudo apt-get update -qq >/dev/null 2>&1; sudo apt-get install -y qemu-system-x86 sshpass >/dev/null 2>&1
    kvm=''; [ -e /dev/kvm ] && kvm=-enable-kvm
    sudo qemu-system-x86_64 $kvm -m 512 -drive "file=/tmp/chr-$v.img,format=raw,if=virtio" -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 -display none -daemonize > "$out/ros_qemu.txt" 2>&1 || { note "NOT RUN  routeros: the virtual machine did not start"; return; }
    SO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR"
    ok=0; for i in $(seq 1 40); do sshpass -p '' ssh $SO -p 2222 admin@127.0.0.1 '/system resource print' > "$out/ros_first.txt" 2>&1 && { ok=1; break; }; sleep 6; done
    note "      routeros $v reachable: $ok   kvm: ${kvm:-no}"
    [ "$ok" = 1 ] || { note "NOT RUN  routeros: it never answered on SSH ($(tail -1 "$out/ros_first.txt" | cut -c1-100))"; return; }
    mkdir -p ~/.ssh; [ -f ~/.ssh/id_rsa ] || ssh-keygen -q -t rsa -b 2048 -N '' -f ~/.ssh/id_rsa
    sshpass -p '' scp $SO -P 2222 ~/.ssh/id_rsa.pub admin@127.0.0.1:e30key.pub > "$out/ros_key.txt" 2>&1
    sshpass -p '' ssh $SO -p 2222 admin@127.0.0.1 '/user ssh-keys import public-key-file=e30key.pub user=admin' >> "$out/ros_key.txt" 2>&1
    ssh $SO -p 2222 admin@127.0.0.1 '/system identity print' >> "$out/ros_key.txt" 2>&1 || { note "NOT RUN  routeros: key login could not be set up"; return; }
    export EDGE_VAULT=$HOME/e30
    Q() { ssh $SO -p 2222 admin@127.0.0.1 "$1" 2>&1; }
    R ros_collect "6|127.0.0.1|admin|2222|1|2|3||||" sh "$W/edge30.sh" remote
    c=$(ls "$EDGE_VAULT"/remote/routeros-127.0.0.1/collect-*.txt 2>/dev/null | head -1)
    check "routeros: collect saved the router's answers" "$([ -s "$c" ] && echo 1 || echo 0)"
    check "routeros: the collect is cut into named parts" "$([ "$(grep -c '^=====E30 ' "$c" 2>/dev/null)" -ge 10 ] && echo 1 || echo 0)"
    check "routeros: it holds the whole configuration (export)" "$(has '^/(interface|ip|system) ' "$c")"
    check "routeros: the router refused none of the commands" "$(hasnt 'bad command|syntax error|expected end of command|no such item' "$c")"
    R ros_block "1|5|203.0.113.77|yes||" sh "$W/edge30.sh" remote
    Q '/ip firewall address-list print; /ip firewall raw print' > "$out/ros_after_block.txt"
    check "routeros: block put the address on the router's own list" "$(has '203\.0\.113\.77' "$out/ros_after_block.txt")"
    check "routeros: the two drop rules exist" "$([ "$(grep -cE 'edge30-(in|out)' "$out/ros_after_block.txt")" -ge 2 ] && echo 1 || echo 0)"
    R ros_hunt "1|3||" sh "$W/edge30.sh" remote
    check "routeros: hunt shows the raw rules changed" "$(has 'Raw rules and address lists: CHANGED' "$out/ros_hunt.txt")"
    R ros_logs "1|4|q||" sh "$W/edge30.sh" remote
    check "routeros: logs came back, logins first" "$(has '=====E30 LOGINS' "$out/ros_logs.txt")"
    R ros_unblock "1|6|203.0.113.77|yes||" sh "$W/edge30.sh" remote
    Q '/ip firewall address-list print' > "$out/ros_after_unblock.txt"
    check "routeros: unblock took it off the list" "$(hasnt '203\.0\.113\.77' "$out/ros_after_unblock.txt")"
    cp "$c" "$out/ros_collect_file.txt" 2>/dev/null; head -c 20000 "$out/ros_collect_file.txt" > "$out/ros_collect_head.txt"; rm -f "$out/ros_collect_file.txt"
    scan ros
}
ros
exit 0
