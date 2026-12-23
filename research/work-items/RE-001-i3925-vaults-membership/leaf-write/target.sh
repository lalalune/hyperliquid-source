set -eu
b=artifacts/node/115/hl-node
grep -E '^0x(4472ea0|447db40|3708fc0|3506430|4717ed0)\s' work/index/node-115-fde.tsv
for r in '4473056 44730a8' '447dcf6 447dd48' '3708fc0 37090ac' '3506430 35064d3' '3506c6f 3506c90'; do
    set -- $r
    objdump -w -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"
done
readelf -rW "$b" | grep -E '^00000000064df(480|568|508|b50)'
