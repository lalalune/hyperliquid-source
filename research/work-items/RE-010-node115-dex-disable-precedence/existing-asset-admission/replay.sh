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

for tag in (0, 1):
    for t, expected in [(0x60a7a8, 0x2c4775d), (0x60a800, 0x2c47a67)]:
        off = t + 4*tag
        buf = bytearray(data[off:off+4])
        print(tag, hex(off), buf.hex(), hex(expected))
        assert t + struct.unpack("<i", buf)[0] == expected
        buf[0] ^= 1
        assert t + struct.unpack("<i", buf)[0] != expected
for lo, hi in [(0x2c47660, 0x2c476ae), (0x2c4775d, 0x2c47777),
               (0x2c479a3, 0x2c479ad), (0x2c47a67, 0x2c47b33),
               (0x2c47f4c, 0x2c47fb3), (0x2c4834f, 0x2c483eb),
               (0x2c48585, 0x2c485b2)]:
    dump(lo, hi)
for va, reg, value in [(0x2c47b01, "al", 1), (0x2c47a67, "cl", 8)]:
    buf = bytearray(data[va-4096:va-4096+2])
    def matches():
        op = next(md.disasm(buf, va))
        return op.mnemonic == "mov" and op.op_str == f"{reg}, {value}"
    assert matches()
    buf[1] ^= 1
    assert not matches()
print("table_mutations_detected=4/4 immediate_mutations_detected=2/2")
PY
base=4334796063ed29af1f600fd2fc0e18d112023408
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
cat "$dir/base.log"
grep -qF "left: Err(UnauthorizedDeployer)" "$dir/base.log"
grep -qF "right: Err(DexDisabled(ValidatorDisabled))" "$dir/base.log"
echo 'Current registry'
test_registry . green
