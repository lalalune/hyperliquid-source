set -eu
b=artifacts/node/115/hl-node
grep -E '^0x(3708fc0|3506430)\s' work/index/node-115-fde.tsv
for r in '35064d3 35066db' '35069ff 3506c90'; do
    set -- $r
    objdump -wd -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"
done
