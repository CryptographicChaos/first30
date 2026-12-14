#!/bin/bash
out=$1; mkdir -p "$out"; W=$PWD
R() { n=$1; a=$2; shift 2; python3 "$W/t/ptyrun.py" "$a" "$@" > "$out/$n.txt" 2>&1; }
{ sw_vers; uname -a; for s in sh bash zsh dash; do command -v $s >/dev/null && { $s -n first30.sh && echo "$s -n ok"; }; done; } > "$out/_summary.txt" 2>&1
for m in scout where recon hunt services users clock cheat kit; do R mac_$m "1||" sudo sh "$W/first30.sh" $m; done
sudo cp first30.sh /tmp/f.sh; h0=$(shasum -a 256 /tmp/f.sh | cut -c1-64)
R mac_refresh "yes|yes" sudo sh /tmp/f.sh refresh
h1=$(shasum -a 256 /tmp/f.sh | cut -c1-64); [ "$h0" != "$h1" ] && echo "PASS  refresh replaced the copy" >> "$out/_summary.txt" || echo "FAIL  refresh" >> "$out/_summary.txt"
exit 0
