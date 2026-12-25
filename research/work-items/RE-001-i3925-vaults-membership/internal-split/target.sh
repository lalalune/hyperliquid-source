set -eu
grep -E '^0x(3708fc0|3506430)\s' work/index/node-115-fde.tsv
objdump -wd -Mintel --start-address=0x3506680 --stop-address=0x3506a7e artifacts/node/115/hl-node
