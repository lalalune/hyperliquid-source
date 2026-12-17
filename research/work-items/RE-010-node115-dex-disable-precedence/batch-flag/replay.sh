#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep -E 'pc=0+2c(47660|66730|66a20|66d00|66fe0|672c0)'
readelf -WS "$b" | grep -E ' .text | .rodata '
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

# Raw index, preparation VA, helper start/end, success store, permission.
rows = [
    (6, 0x2c47bd2, 0x2c66a20, 0x2c66cfd, 0x2c66bb9, 13),
    (7, 0x2c47826, 0x2c66fe0, 0x2c672bd, 0x2c67179, 14),
    (8, 0x2c476ae, 0x2c66730, 0x2c66a1d, 0x2c668d9, 15),
    (9, 0x2c476ae, 0x2c66730, 0x2c66a1d, 0x2c668d9, 18),
    (10, 0x2c476ae, 0x2c66730, 0x2c66a1d, 0x2c668d9, 22),
    (12, 0x2c47b3a, 0x2c672c0, 0x2c6759d, 0x2c67459, 16),
    (13, 0x2c4778e, 0x2c66d00, 0x2c66fdd, 0x2c66e99, 17),
]
def edge(t, i):
    off = t + 4*i
    va = t + struct.unpack_from("<i", data, off)[0]
    print(i, hex(off), data[off:off+4].hex(), hex(va))
    return va

def decode(va, size):
    return list(md.disasm(data[va-4096:va-4096+size], va))

def success(buf, va):
    ops = list(md.disasm(buf, va))
    return [(i.mnemonic, i.op_str) for i in ops] == [
        ("mov", "byte ptr [rbx + 0x28], 1"), ("mov", "word ptr [rbx], 0x1a2")]

dump(0x2c47660, 0x2c4775d)
dump(0x2c4778e, 0x2c478be)
dump(0x2c47b3a, 0x2c47c6a)
dump(0x2c48305, 0x2c483eb)
dump(0x2c48585, 0x2c485b2)
seen = set()
for raw, prep, lo, hi, flag, tag in rows:
    assert edge(0x60a7a8, raw) == prep
    ops = decode(prep, 0xaf if raw in (8,9,10) else 0x98)
    assert [i.op_str for i in ops if i.mnemonic == 'call'] == [hex(lo)]
    assert any(i.op_str == 'eax, byte ptr [rsp + 0x98]' for i in ops)
    if raw in (8,9,10):
        ops = decode(edge(0x60a800, raw), 4)
    assert ops[-2 if len(ops)==2 else -3].op_str == 'cl, ' + hex(tag)
    assert ops[-1].op_str == '0x2c4834f'
    if lo in seen:
        continue
    seen.add(lo)
    dump(lo, hi)
    assert [i.address for i in decode(lo, hi-lo)
            if i.op_str == 'word ptr [rbx], 0x1a2'] == [flag+4]
    buf = bytearray(data[flag-4096:flag-4096+9])
    assert success(buf, flag)
    buf[3] ^= 1
    assert not success(buf, flag)
print("routes=7 helpers=5 altered_success_flags_detected=5")
PY
base=5b0a2508d7fa277614d0b567f44ec5252151d10a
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
