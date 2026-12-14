out=$1; mkdir -p "$out"; W=$(pwd)
R() { n=$1; a=$2; shift 2; python3 "$W/t/ptyrun.py" "$a" "$@" > "$out/$n.txt" 2>&1; }
{ freebsd-version; uname -a; sh -n first30.sh && echo "sh -n ok"; } > "$out/_summary.txt" 2>&1
for m in scout where recon hunt services users clock cheat kit; do R bsd_$m "1||" sh "$W/first30.sh" $m; done
cp first30.sh /tmp/f.sh; h0=$(sha256 -q /tmp/f.sh)
R bsd_refresh "yes|yes" sh /tmp/f.sh refresh
h1=$(sha256 -q /tmp/f.sh); [ "$h0" != "$h1" ] && echo "PASS  refresh replaced the copy" >> "$out/_summary.txt" || echo "FAIL  refresh" >> "$out/_summary.txt"
exit 0
