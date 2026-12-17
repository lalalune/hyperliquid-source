set -euo pipefail
bin=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
objdump --version | head -1
readelf --version | head -1
grep -E '^0x(23ebea0|23f5460)\s' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep -E '^0+64(e5ae8|e4e80|e5b20|e5b18|df508) '
objdump -dw -Mintel --start-address=0x23ecf54 --stop-address=0x23ecf85 "$bin" | grep '^ 23e'
objdump -dw -Mintel --start-address=0x23f5460 --stop-address=0x23f588f "$bin" |
    awk '/^ 23f/ && ($1 ~ /^23f(5474|54a[58]|54ab|5699|56b6|56e0|577a|57c5):/ ||
    ($1 >= "23f54da:" && $1 < "23f5592:") ||
    ($1 >= "23f55bb:" && $1 < "23f5655:") ||
    ($1 >= "23f570c:" && $1 < "23f5730:") || $1 >= "23f57f0:")'
