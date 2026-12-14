#!/bin/bash
out=$1; mkdir -p "$out"; W=$PWD
R() { n=$1; a=$2; shift 2; python3 "$W/t/ptyrun.py" "$a" "$@" > "$out/$n.txt" 2>&1; }
sumf="$out/_summary.txt"
note() { echo "$*" >> "$sumf"; }
check() { if [ "$2" = 1 ]; then note "PASS  $1"; else note "FAIL  $1"; fi; }
badpat='not found|syntax error|unexpected|bad substitution|unbound variable|[Ii]llegal option|invalid option|No such file or directory|unrecognized option|Usage: '
scan() { for f in "$out"/$1_*.txt; do c=$(grep -cE "$badpat" "$f"); [ "$c" -gt 0 ] && { note "      $(basename "$f"): $c suspect lines"; grep -E "$badpat" "$f" | head -4 | cut -c1-180 | sed 's/^/          /' >> "$sumf"; }; done; }

# ---- the runner itself: real Ubuntu with real systemd ----
note "=== host: $(. /etc/os-release; echo "$PRETTY_NAME"), systemd $(systemctl --version | head -1)"
H="sudo sh $W/first30.sh"
for m in where recon hunt bugs services plumbing findpass scout report facts notes reminders users clock kit domain; do R host_$m "" $H $m; done
sudo useradd -m f30t; echo "f30t:$(head -c 12 /dev/urandom | base64)" | sudo chpasswd
R host_lock "1|yes" $H user f30t
check "host: lock (passwd -S says $(sudo passwd -S f30t | awk '{print $2}'))" "$(sudo passwd -S f30t | awk '{print ($2=="L")?1:0}')"
PTY_IDLE=150 PTY_MAX=200 R host_remove "4|yes|yes|yes" $H user f30t
sudo useradd -m f30u
PTY_IDLE=150 PTY_MAX=200 R host_trace "4|yes" sudo bash -c 'PS4="+\${EPOCHSECONDS} "; set -x; . '"$W"'/first30.sh user f30u'
grep -aE '^\++[0-9]{10} ' "$out/host_trace.txt" | awk '{ i = match($0, /[0-9]/); t = substr($0, i, 10) + 0; if (p && t - p >= 3) print (t - p) "s were spent in: " prev; p = t; prev = substr($0, 1, 200) }' > "$out/host_trace_gaps.txt"
grep -aE '^\++[0-9]{10} ' "$out/host_trace.txt" | tail -4 | cut -c1-200 >> "$out/host_trace_gaps.txt"
rm -f "$out/host_trace.txt"
sed 's/^/      trace: /' "$out/host_trace_gaps.txt" | head -8 >> "$sumf"
check "host: account removed" "$(getent passwd f30t >/dev/null && echo 0 || echo 1)"
R host_cheat "1||" $H cheat
R host_menu "q" $H
check "host: the short menu lists 37 (logs) and every line fits 80 columns" "$(awk '/^ *[0-9]+ [A-Z]/ || /^\* = CHANGES/ { if (length($0) > 79) b = 1 } / 37 Logs/ { m = 1 } END { print (m && !b) ? 1 : 0 }' "$out/host_menu.txt")"
R host_logs0 "0||" $H logs
check "host: a wrong number in the logs list gets a plain answer, no raw error" "$(grep -q 'There is no number 0' "$out/host_logs0.txt" && ! grep -q '^sed: ' "$out/host_logs0.txt" && echo 1 || echo 0)"
R host_usage "" $H nosuchmode
check "host: the help text lists logs and shell" "$(grep -q '^  logs ' "$out/host_usage.txt" && grep -q '^  shell ' "$out/host_usage.txt" && echo 1 || echo 0)"
R host_logs "A|q|" $H logs
PTY_IDLE=10 R host_why "1|sysemctl restart ssh|no||1|passwd <name>|no||1|ls -z /tmp|yes||1|echo \"abc|no||3|cat: /etc/shadow: Permission denied|||" $H why
check "host: E names a mistyped command and the close ones" "$(grep -q 'no command called "sysemctl"' "$out/host_why.txt" && grep -q 'close.*systemctl' "$out/host_why.txt" && echo 1 || echo 0)"
check "host: E sees a placeholder left in the line" "$(grep -q 'still has a placeholder in it: <name>' "$out/host_why.txt" && echo 1 || echo 0)"
check "host: E runs a command and explains a wrong option" "$(grep -q 'does not know that option' "$out/host_why.txt" && grep -q 'ended with code 2' "$out/host_why.txt" && echo 1 || echo 0)"
check "host: E sees a quote that is not closed" "$(grep -q 'double quote' "$out/host_why.txt" && echo 1 || echo 0)"
check "host: E explains a typed error message" "$(grep -q 'You are not allowed' "$out/host_why.txt" && echo 1 || echo 0)"
PTY_IDLE=8 R host_shellfail "sysemctl restart ssh|exit|" $H shell
check "host: the script's shell remembers the command that failed" "$(sudo grep -q 'sysemctl restart ssh' /root/bk/shell_fails.txt 2>/dev/null && echo 1 || echo 0)"
PTY_IDLE=8 R host_why2 "2|1|no|||" $H why
check "host: E lists it and explains it" "$(grep -q 'Which command' "$out/host_why2.txt" && grep -q 'no command called "sysemctl"' "$out/host_why2.txt" && echo 1 || echo 0)"
PTY_IDLE=8 R host_c19 "19|7|1|exit||||" $H cheat
check "host: cheat 19 lists what you see, then steps to pick" "$(grep -q 'A service will not start' "$out/host_c19.txt" && grep -q 'This step:' "$out/host_c19.txt" && grep -q 'Back in first30\|type exit' "$out/host_c19.txt" && echo 1 || echo 0)"
check "host: logs lists named logs with line counts" "$(grep -cE '\([0-9]+ lines\)' "$out/host_logs.txt" | awk '{print ($1>3)?1:0}')"
check "host: the logins log is found and comes first" "$(grep -E '^  1  ' "$out/host_logs.txt" | head -1 | grep -q 'LOGINS' && echo 1 || echo 0)"
note "      logs found on the host: $(grep -E '^  [0-9]+  [A-Z]' "$out/host_logs.txt" | sed 's/   (.*//; s/^ *[0-9]* *//; s/:.*//' | sort -u | tr '\n' ';' | cut -c1-300)"
check "host: cheat sheet lists commands" "$(grep -c 'getent\|passwd\|awk' "$out/host_cheat.txt" | awk '{print ($1>3)?1:0}')"
R host_zone "3|1|yes" $H clock
check "host: time zone is now $(timedatectl show -p Timezone --value)" "$([ "$(timedatectl show -p Timezone --value)" = America/Los_Angeles ] && echo 1 || echo 0)"
R host_sync "1|time.cloudflare.com|yes" $H clock
R host_follow "2|time.cloudflare.com|yes" $H clock
( ls /etc/systemd/timesyncd.conf.d/ 2>&1; grep -rs cloudflare /etc/chrony* /etc/systemd/timesyncd.conf.d 2>&1 | head -5; timedatectl 2>&1 ) > "$out/host_follow_check.txt"
check "host: the time server was written into the time service's settings" "$(grep -rqs cloudflare /etc/chrony* /etc/systemd/timesyncd.conf.d && echo 1 || echo 0)"
sudo systemctl mask --now cron 2>/dev/null; sudo systemctl stop ssh 2>/dev/null
R host_services2 "" $H services
check "host: a masked service is flagged" "$(grep -ci 'cron.*mask\|mask.*cron' "$out/host_services2.txt" | awk '{print ($1>0)?1:0}')"
R host_unmask "cron|yes|yes|yes|yes" $H services
check "host: cron unmasked and running again (is $(systemctl is-active cron))" "$([ "$(systemctl is-active cron)" = active ] && echo 1 || echo 0)"
sudo cp "$W/first30.sh" /root/f.sh; sudo sh -c 'echo "# changed by someone" >> /root/f.sh'; h0=$(sudo sha256sum /root/f.sh | cut -c1-64)
R host_refresh "yes|yes|yes" sudo sh /root/f.sh refresh
h1=$(sudo sha256sum /root/f.sh 2>/dev/null | cut -c1-64)
check "host: refresh replaced the copy" "$([ -n "$h1" ] && [ "$h0" != "$h1" ] && echo 1 || echo 0)"
scan host

# ---- other distros, real userlands in containers ----
ctest() {
    tag=$1; img=$2; setup=$3
    note "=== $tag ($img)"
    if ! docker run -d --name "$tag" -v "$W":/w:ro "$img" sleep 7200 > "$out/${tag}_start.txt" 2>&1; then note "FAIL  could not start $img"; tail -2 "$out/${tag}_start.txt" >> "$sumf"; return; fi
    X() { docker exec "$tag" sh -c "$1"; }
    D="docker exec -it $tag sh /w/first30.sh"
    X "$setup" > "$out/${tag}_setup.txt" 2>&1
    X 'head -2 /etc/os-release; for s in sh dash bash ash; do command -v $s >/dev/null 2>&1 && { $s -n /w/first30.sh && echo "$s -n ok"; }; done' > "$out/${tag}_syntax.txt" 2>&1
    check "$tag: script parses with this box's shells ($(grep -c 'n ok' "$out/${tag}_syntax.txt"))" "$(grep -q 'n ok' "$out/${tag}_syntax.txt" && ! grep -qi 'syntax' "$out/${tag}_syntax.txt" && echo 1 || echo 0)"
    for m in where recon hunt bugs services plumbing findpass scout report facts users clock kit logs; do R ${tag}_$m "" $D $m; done
    X 'useradd -m f30t 2>/dev/null || adduser -D f30t; echo "f30t:$(head -c 12 /dev/urandom | base64)" | chpasswd' > "$out/${tag}_mkuser.txt" 2>&1
    R ${tag}_lock "1|yes" $D user f30t
    st=$(X "awk -F: '\$1==\"f30t\"{print substr(\$2,1,1)}' /etc/shadow")
    check "$tag: lock (password field now starts with '$st')" "$([ "$st" = '!' ] || [ "$st" = '*' ] && echo 1 || echo 0)"
    R ${tag}_remove "4|yes|yes|yes" $D user f30t
    check "$tag: account removed" "$(X 'grep -q "^f30t:" /etc/passwd' && echo 0 || echo 1)"
    check "$tag: its home folder is gone" "$(X 'test -d /home/f30t' && echo 0 || echo 1)"
    R ${tag}_cheat "1||" $D cheat
    R ${tag}_menu "q" docker exec -it "$tag" sh /w/first30.sh
    R ${tag}_logs0 "0||" $D logs
    check "$tag: 0 in the logs list is refused (or this box has no logs to list)" "$(awk '/\([0-9]+ lines\)/ { lg = 1 } /There is no number 0/ { z = 1 } /^sed: / { b = 1 } END { print (!b && (!lg || z)) ? 1 : 0 }' "$out/${tag}_logs0.txt")"
    check "$tag: the short menu lists 37 (logs) and every line fits 80 columns" "$(awk '/^ *[0-9]+ [A-Z]/ || /^\* = CHANGES/ { if (length($0) > 79) b = 1 } / 37 Logs/ { m = 1 } END { print (m && !b) ? 1 : 0 }' "$out/${tag}_menu.txt")"
    PTY_IDLE=8 R ${tag}_why "1|sysemctl restart ssh|no||1|ls -z /tmp|yes|||" $D why
    check "$tag: E names a mistyped command" "$(grep -q 'no command called "sysemctl"' "$out/${tag}_why.txt" && echo 1 || echo 0)"
    check "$tag: E runs a command and explains what it says" "$(grep -q 'What that means' "$out/${tag}_why.txt" && echo 1 || echo 0)"
    PTY_IDLE=8 R ${tag}_c19 "19|8|||" $D cheat
    check "$tag: cheat 19 gives steps to pick for this box" "$(grep -q "service's program is gone" "$out/${tag}_c19.txt" && grep -qE '^ +[0-9]+  ' "$out/${tag}_c19.txt" && echo 1 || echo 0)"
    R ${tag}_cheat14 "14|||||" $D cheat
    R ${tag}_zone "3|1|yes" $D clock
    check "$tag: time zone set ($(X 'date +%Z'))" "$(X 'date +%Z' | grep -qE 'P[SD]T' && echo 1 || echo 0)"
    X '. /w/t/fx.sh' > "$out/${tag}_reinstall.txt" 2>&1
    case "$tag" in slackware) ;; *) check "$tag: a deleted program came back from its package" "$(grep -q 'file is back' "$out/${tag}_reinstall.txt" && echo 1 || echo 0)" ;; esac
    sed -n '1,12p' "$out/${tag}_reinstall.txt" | cut -c1-200 | sed 's/^/      /' >> "$sumf"
    X 'cp /w/first30.sh /root/f.sh; echo "# changed by someone" >> /root/f.sh'; h0=$(X 'sha256sum /root/f.sh' | cut -c1-64)
    R ${tag}_refresh "yes|yes|yes" docker exec -it "$tag" sh /root/f.sh refresh
    h1=$(X 'sha256sum /root/f.sh' 2>/dev/null | cut -c1-64)
    check "$tag: refresh replaced the copy" "$([ -n "$h1" ] && [ "$h0" != "$h1" ] && echo 1 || echo 0)"
    if [ "$tag" = alpine ]; then
        X 'apk add --no-cache openrc nginx >/dev/null 2>&1; mkdir -p /run/openrc; touch /run/openrc/softlevel; rc-service nginx start; sleep 1; pkill -9 nginx; sleep 1; rc-service nginx status' > "$out/alpine_openrc_before.txt" 2>&1
        R alpine_openrc_fix "nginx|yes|yes|yes" $D services
        X 'rc-service nginx status; pgrep nginx | head -2' > "$out/alpine_openrc_after.txt" 2>&1
        check "alpine: real OpenRC, crashed nginx restarted by the script" "$(X 'pgrep nginx >/dev/null' && echo 1 || echo 0)"
        sed 's/^/      before: /' "$out/alpine_openrc_before.txt" | tail -2 >> "$sumf"
    fi
    scan "$tag"
    docker rm -f "$tag" >/dev/null 2>&1
}
ctest alpine    alpine:3.22            'apk add --no-cache tzdata >/dev/null 2>&1'
ctest arch      archlinux:latest       'true'
ctest debian    debian:12              'apt-get update >/dev/null 2>&1; apt-get install -y procps curl >/dev/null 2>&1'
ctest rocky     rockylinux:9           'true'
ctest fedora    fedora:latest          'true'
ctest opensuse  opensuse/leap:15.6     'true'
ctest slackware vbatts/slackware:15.0  'true'
ctest void      ghcr.io/void-linux/void-glibc-full:latest 'true'
ctest ubuntu22  ubuntu:22.04           'apt-get update >/dev/null 2>&1; apt-get install -y procps curl >/dev/null 2>&1'
ctest alma8     almalinux:8            'true'
exit 0
