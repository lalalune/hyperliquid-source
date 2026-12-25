#!/bin/bash
# Controls at 8 codegen units on a copy of this packet: sizes of the Vec<u64> collects in the linked binary.
# one:    only ids_a is kept;  direct: main calls ids_a/ids_b instead of taking their addresses;
# large:  L1MapIter declares Large before Small. Usage: controls.sh OUT
set -euo pipefail
p=$(realpath "$(dirname "$0")"); out=$(realpath -m "$1")
for v in base one direct large; do
    rm -rf "$out/$v"; mkdir -p "$out/$v"; cp -r "$p/Cargo.toml" "$p/Cargo.lock" "$p/app" "$p/ext" "$out/$v/"
    m="$out/$v/app/src/main.rs"; l="$out/$v/ext/src/lib.rs"
    case $v in
        one) sed -i '/black_box(ids_b as fn/d' "$m" ;;
        direct) sed -i 's/black_box(ids_a as fn(&Book) -> BTreeSet<u64>);/black_box(ids_a(b));/; s/black_box(ids_b as fn(&Book) -> BTreeSet<u64>);/black_box(ids_b(b));/' "$m" ;;
        large) python3 - "$l" <<"PY2"
import sys
f = sys.argv[1]; s = open(f).read()
a = "    Small(vec_deque::Iter<'a, (K, V)>),\n    Large(btree_map::Iter<'a, K, V>),\n"
assert a in s
open(f, "w").write(s.replace(a, "    Large(btree_map::Iter<'a, K, V>),\n    Small(vec_deque::Iter<'a, (K, V)>),\n"))
PY2
        ;;
    esac
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 CARGO_TARGET_DIR="$out/$v/t" cargo +1.95.0 build -p app --release --locked         --manifest-path "$out/$v/Cargo.toml" >/dev/null 2>&1
    echo "$v" $(nm -S "$out/$v/t/release/app" | awk '$4 ~ /SpecFromIter.*9from_iter/ {printf "%d ", strtonum("0x" $2)}')
    nm -S "$out/$v/t/release/app" | awk '$4 ~ /SpecFromIter.*9from_iter/ && $2 == "00000000000003ce" {print $1}' | while read -r a; do
        python3 - "$p" "$out/$v/t/release/app" "$a" <<"PY2"
import json, struct, sys
from pathlib import Path
p, binary, va = Path(sys.argv[1]), Path(sys.argv[2]).read_bytes(), int(sys.argv[3], 16)
doc = json.loads((p / "census.json").read_text())
r = doc["records"][0]
want = (p / "bodies.bin").read_bytes()[r["source_offset"]:r["source_offset"] + 974]
off, = struct.unpack_from("<Q", binary, 0x20)
for i in range(struct.unpack_from("<H", binary, 0x38)[0]):
    kind, _, start, vaddr, _, filesz, *_ = struct.unpack_from("<IIQQQQQQ", binary, off + 56 * i)
    if kind == 1 and vaddr <= va < vaddr + filesz:
        got = binary[start + va - vaddr:start + va - vaddr + 974]
masked = set(f["offset"] + k for f in r["relocations"] for k in range(4))
diff = sum(1 for i in range(974) if i not in masked and got[i] != want[i])
print("  body at 0x%x: bytes differing from bodies.bin outside the 11 relocation fields: %d" % (va, diff))
PY2
    done
done
