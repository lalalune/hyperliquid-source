set -eu
for addr in 4717ed0 3ec8320; do
    row=$(grep "^0x$addr\s" work/index/node-115-fde.tsv)
    echo "$row"
    objdump -wd -Mintel --start-address=0x$addr --stop-address="$(cut -f2 <<<"$row")" artifacts/node/115/hl-node
done
