set -eu
b=artifacts/node/115/hl-node
grep -E '^0x(4472ea0|447db40|4717ed0|3ee6740)\s' work/index/node-115-fde.tsv
for r in '4472ea0 447329a' '447db40 447df3c' '4717ed0 4717fa2' '3ee6740 3ee687c'; do
    set -- $r
    objdump -wd -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"
done
readelf -rW "$b" | grep '^00000000064e4ea8'
