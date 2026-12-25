set -eu
t=artifacts/node/115/hl-node
sha256sum "$t"
readelf -Wr "$t" | grep '^00000000064e6320 '
for a in 3ec8320 3edb5d0; do
    row=$(grep "^0x$a\s" work/index/node-115-fde.tsv)
    echo "$row"
    end=$(cut -f2 <<<"$row")
    if [[ $a == 3ec8320 ]]; then end=0x3ec8420; fi
    objdump -wd -Mintel --start-address=0x$a --stop-address="$end" "$t"
done
