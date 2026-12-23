set -eu
grep '^0x4717440\s' work/index/node-115-fde.tsv
objdump -wd -Mintel --start-address=0x4717440 --stop-address=0x47175ab artifacts/node/115/hl-node
grep '^0x45927a0\s' work/index/node-115-fde.tsv
objdump -wd -Mintel --start-address=0x45927a0 --stop-address=0x4592977 artifacts/node/115/hl-node
