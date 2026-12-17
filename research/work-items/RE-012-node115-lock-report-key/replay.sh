set -euo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
objdump --version | head -1
python3 --version
readelf -WS "$b" | grep -E ' \.text | \.rodata '
readelf -Wr "$b" | grep -E '^0*(64e70a0|64e0b00|64df508|64df6f0|64df720) '
# Decode from the unwind start and retain selected instructions with original bytes.
slice() {
    local end
    end=$(awk -v a="0x$1" '$1==a {print $2}' work/index/node-115-fde.tsv)
    echo "$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$b" |
        sed -E 's/ <.*//;s/[[:space:]]+/ /g' | grep -E "^ ($2):"
}
slice 4fcac10 '4fcaf(76|81|83|8b|96|9a)'
slice 47718a0 '47718(b1|b4|cf|d5|dc|df|e2|e4|e7|ed|f4)|47719(02|10|5a|6f|83|8b|90)'
slice 476be20 '476be(28|2b|2f|33|37|3c|41|46|4b|50|55)'
slice 477cb30 '477cb(47|a3|a7|b3|b8|bd|d8|db|e1|e9|f1|f9|fe)|477cc(06|b3|c8|df|e2|e5|e8|f0)|477ce(d0|d4|e4|e9|ee)|477cf(0e|11|17|23|2b|33|3b|43|4b|c4|cd|cf|f7|fc)|477d0(04|1f)'
slice 1508b00 '1508b(29|2e|32|41|57|6a|7b)|1508c(09|11|31|41|45|49|8d|95|aa|b2|b6|ba|e1|f5|f9|fd)|1508d(12|25|29|2c|6f|72|76)'
slice 15ebbc0 '15ebbc.'
slice 15eb990 '15eb99[058a]|15eb9a8'
python3 - "$b" <<'PY'
import struct, sys
from pathlib import Path

elf = Path(sys.argv[1]).read_bytes()
def check(va, size, predicate, bias=0x1000):
    raw = elf[va-bias:va-bias+size]
    if not predicate(raw):
        raise ValueError(hex(va))
    # Flip the low displacement byte or the first data byte below the SHA check.
    pos = 2 if bias else 0
    bad = bytearray(raw)
    bad[pos] ^= 1
    if predicate(bad):
        raise ValueError("accepted mutation at " + hex(va))
    print(hex(va), raw.hex(), "OK, mutation rejected")

for va, op, target in [
    (0x477cbdb, '0f84', 0x477ccb3), (0x477cf11, '0f84', 0x477cfc4),
    (0x477cc06, 'ff15', 0x64e0b00), (0x477cf4b, 'ff15', 0x64e0b00),
    (0x477cce8, 'ff15', 0x64df508), (0x477d004, 'ff15', 0x64df508),
]:
    check(va, 6, lambda x: x[:2].hex() == op and va+6+struct.unpack('<i', x[2:])[0] == target)
for va, expected in [(0x434571, bytes.fromhex('c0013ac000')), (0x451b60, b'/'*16),
                     (0x451f20, b':'*16), (0x452670, b'/'*8), (0x4559f0, b':'*8)]:
    check(va, len(expected), lambda x: x == expected, 0)
PY
