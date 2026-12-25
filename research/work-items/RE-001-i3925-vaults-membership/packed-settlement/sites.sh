set -eu
t=artifacts/node/115/hl-node
grep '^0x44ae810\s' work/index/node-115-fde.tsv
objdump -wd -Mintel --start-address=0x44af13c --stop-address=0x44af19c "$t"
readelf -Wr "$t" | grep '^00000000064e4ea8 '
