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

def targets(raw, image):
    return tuple(t + struct.unpack_from("<i", image, t + 4 * raw)[0]
                 for t in (0x60a7a8, 0x60a800))

routes = {
    2: (0x2c4797b, 0x2c47b33),
    3: (0x2c478c3, 0x2c48305),
    4: (0x2c47994, 0x2c4833d),
    5: (0x2c4798f, 0x2c48345),
    14: (0x2c47994, 0x2c4830d),
    15: (0x2c478be, 0x2c4831d),
    17: (0x2c479ad, 0x2c48325),
}
for raw, pair in routes.items():
    assert targets(raw, data) == pair
    for t, addr in zip((0x60a7a8, 0x60a800), pair):
        pos = t + raw * 4
        print(raw, hex(pos), data[pos:pos+4].hex(), hex(addr))
        bad = bytearray(data[:0x60a848])
        bad[pos] ^= 1
        assert targets(raw, bad) != pair
print("14/14 altered table entries detected")
for bounds in [(0x2c47660, 0x2c476ae), (0x2c478be, 0x2c47a67),
               (0x2c47b33, 0x2c47b3a), (0x2c47cf5, 0x2c47ebd),
               (0x2c481ca, 0x2c483eb), (0x2c48585, 0x2c485b2)]:
    dump(*bounds)
PY
base=5eaf8134e56edc0516894241bbf1ee52646a7311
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
