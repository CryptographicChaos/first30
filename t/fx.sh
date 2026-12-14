S=/w/first30.sh
ext() { awk -v n="$1" 'index($0, n "() {") == 1 { p = 1 } p { print } p && (/^}/ || (index($0, n "() {") == 1 && /}[[:space:]]*$/)) { exit }' "$S"; }
say() { printf '%s\n' "$*"; }
eval "$(ext have)"; eval "$(ext pkg_owner)"; eval "$(ext reinstall_cmd)"
. /etc/os-release
case "$ID" in alpine) apk add --no-cache less >/dev/null 2>&1; F=/usr/bin/less ;; *) F=$(command -v gzip || command -v sed); F=$(readlink -f "$F") ;; esac
echo "distro: $ID   file: $F"
echo "owner while the file is there: [$(pkg_owner "$F")]"
echo "command while the file is there: [$(reinstall_cmd "$F")]"
mv "$F" /root/f30_gone
echo "owner after the file is deleted: [$(pkg_owner "$F")]"
C=$(reinstall_cmd "$F"); echo "command after the file is deleted: [$C]"
case "$ID" in
    slackware) echo "not run here (no package server set up in this image)" ;;
    *) if [ -n "$C" ]; then yes y 2>/dev/null | sh -c "$C" > /root/ri.log 2>&1; echo "exit code: $?"; tail -4 /root/ri.log; fi ;;
esac
if [ -e "$F" ]; then echo "RESULT: the deleted file is back"; else echo "RESULT: the file is NOT back"; cp /root/f30_gone "$F"; fi
