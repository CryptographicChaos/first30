out=$1; mkdir -p "$out"; W=$(pwd)
R() { n=$1; a=$2; shift 2; python3 "$W/t/ptyrun.py" "$a" "$@" > "$out/$n.txt" 2>&1; }
S="$out/_summary.txt"
check() { if [ "$2" = 1 ]; then echo "PASS  $1" >> "$S"; else echo "FAIL  $1" >> "$S"; fi; }
has() { grep -qE "$1" "$2" 2>/dev/null && echo 1 || echo 0; }
hasnt() { grep -qE "$1" "$2" 2>/dev/null && echo 0 || echo 1; }
export PTY_IDLE=12 PTY_MAX=120
{ freebsd-version; uname -a; sh -n first30.sh && echo "first30.sh: sh -n ok"; sh -n edge30.sh && echo "edge30.sh: sh -n ok"; } > "$S" 2>&1
for m in scout where; do R bsd_$m "1||" sh "$W/first30.sh" $m; done
cp first30.sh /tmp/f.sh; echo "# changed by someone" >> /tmp/f.sh; h0=$(sha256 -q /tmp/f.sh)
R bsd_refresh "yes|yes" sh /tmp/f.sh refresh
h1=$(sha256 -q /tmp/f.sh); [ "$h0" != "$h1" ] && echo "PASS  first30 refresh replaced the copy" >> "$S" || echo "FAIL  first30 refresh" >> "$S"
# ---- edge30 on real FreeBSD with pf running
kldload pf 2>/dev/null
cat > /etc/pf.conf <<'PF'
table <edge30_bad> persist
set skip on lo0
block drop quick from <edge30_bad>
block drop quick to <edge30_bad>
pass all
PF
pfctl -ef /etc/pf.conf > "$out/pf_start.txt" 2>&1
E="sh $W/edge30.sh"
for m in where firewall doors accounts; do R edge_$m "" $E $m; done
echo "      $(grep -m1 'kind of device' "$out/edge_where.txt" | cut -c1-150)" >> "$S"
check "edge30 freebsd: sees pf as the firewall" "$(has 'its firewall: pf' "$out/edge_where.txt")"
R edge_backup "" $E backup
check "edge30 freebsd: the start-of-game save made a copy" "$(ls -d /root/edge30/snap-*/facts >/dev/null 2>&1 && echo 1 || echo 0)"
R edge_hunt0 "" $E hunt
check "edge30 freebsd: hunt right after the save says nothing changed" "$(has 'Nothing changed' "$out/edge_hunt0.txt")"
R edge_protect "" $E protect 198.51.100.9
check "edge30 freebsd: protect says the allow rule is added by hand here" "$(has 'pass quick from 198.51.100.9' "$out/edge_protect.txt")"
R edge_block "yes" $E block 203.0.113.77
pfctl -t edge30_bad -T show > "$out/edge_table_blocked.txt" 2>&1
check "edge30 freebsd: block put the address in the pf table the rules drop" "$(has '203\.0\.113\.77' "$out/edge_table_blocked.txt")"
R edge_blockprot "yes" $E block 198.51.100.9
check "edge30 freebsd: blocking the protected address is refused" "$(has 'REFUSED' "$out/edge_blockprot.txt")"
pw useradd f30bad 2>/dev/null; mkdir -p /root/.ssh; echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlantedKeyForTheHuntTestOnlyNotARealKey000 planted@test' >> /root/.ssh/authorized_keys
printf 'table <edge30_bad> persist\nset skip on lo0\nrdr pass proto tcp from any to any port 2222 -> 10.0.0.9 port 22\nblock drop quick from <edge30_bad>\nblock drop quick to <edge30_bad>\npass all\n' > /etc/pf.conf; pfctl -f /etc/pf.conf >> "$out/pf_start.txt" 2>&1
R edge_hunt1 "" $E hunt
check "edge30 freebsd: hunt sees the planted account" "$(has 'Accounts and passwords: CHANGED' "$out/edge_hunt1.txt")"
check "edge30 freebsd: hunt sees the planted SSH key" "$(has 'SSH keys.*CHANGED' "$out/edge_hunt1.txt")"
check "edge30 freebsd: hunt sees the planted port forward" "$(has 'Port forwards and address rewrites: CHANGED' "$out/edge_hunt1.txt")"
R edge_unblock0 "0|" $E unblock
pfctl -t edge30_bad -T show > "$out/edge_table_after0.txt" 2>&1
check "edge30 freebsd: typing 0 at the unblock list unblocks nothing" "$([ "$(has 'There is no number 0' "$out/edge_unblock0.txt")" = 1 ] && [ "$(has '203\.0\.113\.77' "$out/edge_table_after0.txt")" = 1 ] && echo 1 || echo 0)"
R edge_unblock "" $E unblock 203.0.113.77
pfctl -t edge30_bad -T show > "$out/edge_table_unblocked.txt" 2>&1
check "edge30 freebsd: unblock took it out of the table" "$(hasnt '203\.0\.113\.77' "$out/edge_table_unblocked.txt")"
R edge_logs "A|q|" $E logs
check "edge30 freebsd: logs lists named logs" "$(has '\([0-9]+ lines\)' "$out/edge_logs.txt")"
R edge_cheat "3||" $E cheat
R edge_pager "||||||||" sh "$W/t/pg.sh" "$W/edge30.sh"
check "edge30 freebsd: the screen-at-a-time reader never shows more than a screen, and loses nothing" "$(awk '/^-- line [0-9]+ of/ { if (rows > worst) worst = rows; rows = 0; s++; next } /^-- end --/ { if (rows > worst) worst = rows; next } /^RC=0 left=0/ { rc = 1; next } { rows++; if (length($0) > 79) wide = 1; if ($0 ~ /^line [0-9]+ /) n++ } END { print (s >= 4 && worst <= 22 && !wide && rc && n == 60) ? 1 : 0 }' "$out/edge_pager.txt")"
R edge_menu "10|0||q" sh "$W/edge30.sh"
check "edge30 freebsd: the menu fits 80 columns, and 0 in the logs list is refused" "$(awk '/^Type a choice and press Enter:/ { past = 1 } !past && (/^ {1,2}[0-9]{1,2}  [A-Z]/ || /^  N  Write/) { if (length($0) > 79) b = 1 } /^sed: |^awk: / { b = 1 } /^ 14  Fresh copy/ { m = 1 } /\([0-9]+ lines\)/ { lg = 1 } /There is no number 0/ { z = 1 } END { print (m && !b && (!lg || z)) ? 1 : 0 }' "$out/edge_menu.txt")"
R edge_paged "5||||||||||q" sh "$W/edge30.sh"
pgr=$(awk '/^Type a choice and press Enter:/ { if (!fin) { rows = 0; on = 1 } next } /^-- line [0-9]+ of [0-9]+/ { if (rows > worst) worst = rows; rows = 0; seen = 1; next } /^-- end --/ { if (rows > worst) worst = rows; on = 0; fin = 1; next } on { rows++; if (seen && length($0) > 79) wide = 1 } END { print (!seen) ? "not needed" : ((worst <= 22 && !wide) ? "ok" : "BAD rows=" worst " wide=" wide) }' "$out/edge_paged.txt")
check "edge30 freebsd: long output is shown one full screen at a time ($pgr)" "$([ "$pgr" = ok ] || [ "$pgr" = "not needed" ] && echo 1 || echo 0)"
check "edge30 freebsd: the cheat sheet lists pf commands" "$(has 'pfctl -sr' "$out/edge_cheat.txt")"
cp edge30.sh /tmp/e.sh; h0=$(cksum < /tmp/e.sh); echo "# changed" >> /tmp/e.sh
R edge_refresh "yes|yes|yes" sh /tmp/e.sh refresh https://raw.githubusercontent.com/CryptographicChaos/first30/tests/edge30.sh
check "edge30 freebsd: fresh copy replaced a changed script" "$([ "$(cksum < /tmp/e.sh)" = "$h0" ] && echo 1 || echo 0)"
for f in "$out"/edge_*.txt; do c=$(grep -cE 'not found|syntax error|unexpected|[Ii]llegal option|No such file|cannot open' "$f"); [ "$c" -gt 0 ] && { echo "      $(basename "$f"): $c suspect lines" >> "$S"; grep -E 'not found|syntax error|unexpected|[Ii]llegal option|No such file|cannot open' "$f" | head -3 | cut -c1-170 | sed 's/^/          /' >> "$S"; }; done
exit 0
