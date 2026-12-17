#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(2c47660\|446af70\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep '^0*64e6a68'
python3 - "$b" <<'PY'
import capstone as cs
import struct
import sys

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
for tag, target in enumerate([0x2c487aa, 0x2c49135]):
    for table, dest in [(0x60a7a8, 0x2c4775d), (0x60a848, target)]:
        va = table + tag * 4
        buf = bytearray(data[va:va+4])
        print(tag, hex(va), buf.hex(), hex(dest))
        assert table + struct.unpack("<i", buf)[0] == dest
        buf[0] ^= 1
        assert table + struct.unpack("<i", buf)[0] != dest

for start, stop in [(0x446af70, 0x446b055), (0x2c47660, 0x2c476ae),
                    (0x2c4775d, 0x2c47777), (0x2c479a3, 0x2c479ad),
                    (0x2c47a6e, 0x2c47b03), (0x2c47f4c, 0x2c480f2),
                    (0x2c487aa, 0x2c488b2), (0x2c49135, 0x2c49256)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop
for va, expected in [(0x2c47768, "jb 0x2c47a6e"), (0x2c47ae3, "jne 0x2c47f4c"),
                     (0x2c47af6, "jne 0x2c47f5b"), (0x2c47f59, "jne 0x2c47fb3"),
                     (0x2c48899, "call 0x2c46270"), (0x2c4923d, "call 0x2c46270")]:
    buf = bytearray(data[va-4096:va-4096+10])
    def decode():
        op = next(md.disasm(buf, va))
        return op.mnemonic + " " + op.op_str, op.size
    insn, size = decode()
    assert insn == expected
    buf[size-1] ^= 1
    assert decode()[0] != expected
print("table_mutations_detected=4/4 control_flow_mutations_detected=6/6")
PY
base=023107ff8c2d3bd6e7664eb50e07f5705a2664cd
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .route_asset_registration' "$dir/base.log"
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
echo "RE-010 registry replay passed"
