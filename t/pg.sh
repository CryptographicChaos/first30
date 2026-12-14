# pg.sh EDGE30-PATH : run the page function of edge30.sh on 60 lines, every third one wider than the screen
VAULT=/tmp/pgt; mkdir -p "$VAULT"
{ echo "VAULT=$VAULT"; sed -n '/^say() {/p; /^strip() {/p; /^ask() {/p' "$1"; sed -n '/^page() {/,/^}/p' "$1"; echo 'page "$VAULT/in.txt"; echo "RC=$? left=$(ls -a "$VAULT" | grep -c "^\.pg")"'; } > "$VAULT/t.sh"
awk 'BEGIN { for (i = 1; i <= 60; i++) { l = "line " i " "; if (i % 3 == 0) { for (j = 0; j < 20; j++) l = l "wide-" j "-text " } print l } }' > "$VAULT/in.txt"
exec sh "$VAULT/t.sh"
