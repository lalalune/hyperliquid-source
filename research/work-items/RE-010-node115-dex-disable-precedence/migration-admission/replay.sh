#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=0000000002c47660'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep '^0*64e6a68'
python3 - "$b" <<'PY'
import capstone as cs
import struct
import sys

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
# Section VA - file offset = 0 for rodata and 0x1000 for text.
def dump(lo, hi):
    end = lo
    for ins in md.disasm(data[lo-0x1000:hi-0x1000], lo):
        print(f"{ins.address:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
        end = ins.address + ins.size
    assert end == hi

def check_edge(table, index, dest):
    off = table + 4*index
    buf = bytearray(data[off:off+4])
    print(hex(off), buf.hex(), index, hex(dest))
    assert table + struct.unpack("<i", buf)[0] == dest
    buf[0] ^= 1
    assert table + struct.unpack("<i", buf)[0] != dest

check_edge(0x60a7a8, 16, 0x2c47777)
for state, dest in enumerate([0x2c48109, 0x2c481aa, 0x2c48156, 0x2c48160]):
    check_edge(0x60a7f0, state, dest)
print("altered_table_entries_detected=5/5")
for lo, hi in [(0x2c47660, 0x2c476ae), (0x2c47777, 0x2c4778e),
               (0x2c47c6a, 0x2c47cf5), (0x2c480f2, 0x2c481ca),
               (0x2c4834f, 0x2c483eb), (0x2c48585, 0x2c48655)]:
    dump(lo, hi)
for off, expected in [(0x60e990, b"perp DEX not disabled"),
                      (0x60e9a5, b"perp DEX already migrated")]:
    raw = data[off:off+len(expected)]
    print(hex(off), raw.hex(), raw)
    assert raw == expected
PY
base=27ef47270a092c9403fa4ed8f2e166cf2845476a
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
# Compile the regression against the original logic with just the new
# error names so all assertions type-check.
python3 - "$dir/src/dex-registry/src/registry.rs" <<'PYBASE'
from pathlib import Path
import sys
f = Path(sys.argv[1])
key = "    DexDisabled(DisabledState),"
f.write_text(f.read_text().replace(key, key + """
    MainDexMigration,
    DexNotDisabled,
    DexAlreadyMigrated,"""))
PYBASE
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
cat "$dir/base.log"
grep -qF 'left: Some(DexDisabled(UserDisabled))' "$dir/base.log"
grep -qF 'right: None' "$dir/base.log"
echo 'Current registry'
test_registry . green
