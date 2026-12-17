#!/usr/bin/env bash
set -euo pipefail
node=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
objdump --version | head -1
readelf -rW "$node" | grep -E '^0+(64df9f8|64e1b98) '
# Decode from the unwind start, retaining just the cited instructions.
excerpt() {
    local end
    end=$(awk -v start="0x$1" '$1 == start {print $2}' work/index/node-115-fde.tsv)
    echo "FDE 0x$1 $end"
    objdump -d -Mintel --insn-width=12 --start-address="0x$1" --stop-address="$end" "$node" |
        sed 's/ <.*//' | grep -E "^ ($2):"
}
excerpt 163a4b0 '163a560'
excerpt 166abb0 '166ab(b7|be|c2|c5|d4|d7|d9)'
objdump -s --start-address=0x46d1b0 --stop-address=0x46d1b4 "$node"
excerpt 1630c90 '163(331d|3327|3339|333e|3346|3351|335c|3373|338f|45fd|4605)'
excerpt 1636460 '163(6471|648c|6491|649d|64b3|6511|6551|658d|6592|65aa|65af|65d9|65de|660e|6618|661e|6635|663c|6660|666e|6670|6674|6685|668d|669c|66a2|66d1|66e0|6755|686d|6892|6897|689c|68aa|68b2|68ba|68cb|6987|699f|69a7|6b87|6bb3|6bb9|713f|7147|714f|7157|715b|71a1|71a9|71ac|71b1|71c1)'
excerpt 1674d30 '167(4d47|4d53|4d57|4d68|4d74|4d99|4d9e|4da8|4db4|4dc2|4dce|4ddf|4dfb|4e10|4e25|4e41|4e56|4e6a|4eab)'
excerpt 2ae41e0 '2ae(6092|6094|6096|62f9)'
objdump -s --start-address=0x43cc77 --stop-address=0x43ccda "$node"
objdump -s --start-address=0x46d43e --stop-address=0x46d483 "$node"
python3 -B research/work-items/RE-012-node115-cli-empty-help/verify.py
