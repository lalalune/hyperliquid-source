#!/usr/bin/env bash
# Run from the repository root after make fde-index. Static reads only.
set -euo pipefail
export LC_ALL=C
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
objdump --version | sed -n '1p'
readelf -rW "$elf" | grep -E '^0*64(e7940|e7e88|e0f70|e0f78|e0aa0) '
objdump -s --start-address=0x458f40 --stop-address=0x458f48 "$elf" | sed 's/[[:space:]]*$//'
objdump -s --start-address=0x4679d0 --stop-address=0x4679dc "$elf" | sed 's/[[:space:]]*$//'

# Decode from unwind starts, export only the selected instructions.
rows() {
    local end
    end=$(awk -v start="0x$1" '$1 == start {print $2}' work/index/node-115-fde.tsv)
    echo "0x$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$elf" |
        grep -E "^ ($2):" | sed 's/ <.*//;s/[[:space:]]*$//'
}
rows 2bdf8f0 '2be5b(3d|44|48|50|55|5a|62)'
rows 54a9c70 '54b04(85|8a|92)'
rows 54b66b0 '54bca(d4|d9|e1)'
rows 3c3c260 '3c3(cd2b|cdd8|cdec|ce1b|ce45|ce4d|ce86|ceff)'
rows 3d66200 '3d662(19|74|df|ff)'
rows 3c35fe0 '3c3(5ff[14]|61f[5c]|6282|6429|643[08f]|644c|6504|6546|66d8|66ff|68c9|691[6b]|6923)'
rows 38781c0 '3878(23d|245|259|25d|266|26a|26c|35e|389)'
rows 454eeb0 '454ef(20|24|2e|32|3c|3f|d9)|454f10[0-9a-f]'
rows 3878630 '3878(6b8|6bc|6c7|6d4|6dc|736|78d|7ab|7da|7dd|7fa|80d|810|817|81a|81c|823|91a|942)'
rows 454f870 '454f(8af|8bf|8d[28]|906|90d|915|91d|984|a26|a76|a84|a87|a92|a96|aa1|aa5|b53|b5b|bc2|c56|cb9|cbb|cc2|cc5|ccc|cd4|cd6|cf3|d97|db8|dd9)'
