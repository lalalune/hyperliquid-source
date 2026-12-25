set -eu
t=artifacts/node/115/hl-node
grep -E '^0x(4717440|44ae810)\s' work/index/node-115-fde.tsv
objdump -wd -Mintel --start-address=0x4717440 --stop-address=0x47175ab "$t"
objdump -wd -Mintel --start-address=0x44aed88 --stop-address=0x44aedfc "$t"
readelf -Wr "$t" | grep '^00000000064e7170 '
