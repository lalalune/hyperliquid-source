#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(2c47660\|446b170\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep "^0*64e7c58"
base=68847f636f9d0f168bc6a896674aa24cc346011c
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .check_creation_deployer' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
from itertools import product
import sys
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, stop in [(0x2c46693,0x2c466f9), (0x2c4693c,0x2c4697b),
                    (0x2c46a32,0x2c46a91), (0x446b170,0x446b2e5)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        ops[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop
def imm(a, name):
    op = ops[a]
    assert op.mnemonic == name
    return op.operands[-1].imm
def rip(a):
    op = ops[a]
    return a + op.size + op.operands[-1].mem.disp
assert rip(0x2c46968) == 0x64e7c58
assert imm(0x2c46975,'jne') == 0x2c46a32
assert imm(0x446b1b8,'jo') == imm(0x446b1c3,'je') == imm(0x446b21e,'jne') == 0x446b1a0
stride = imm(0x446b186,'imul')
assert stride == imm(0x446b1a0,'add') == 0x510
skip = imm(0x446b1ba,'cmp')
mask = imm(0x446b217,'cmp')
ok = imm(0x446b27b,'mov')
assert ok == imm(0x2c4696e,'cmp')
err = imm(0x446b259,'mov')
a,b = rip(0x446b24c),rip(0x446b241)
assert b == a+10 and imm(0x446b22d,'mov') == 26
print(hex(a), data[a:b+16].hex(), data[a:b+16])
assert data[a:b+16] == b'can deploy at most one DEX'

def project(key, rows, ignored=skip, width=20, first_only=False):
    # Include Main as the overflow case of 0 - INT64_MIN.
    for discr, tag, owner in [(1<<63,0,key)] + [(0,t,k) for t,k in rows]:
        if discr == 1<<63 or tag == ignored:
            continue
        lanes = sum(1<<i for i in range(16)
                    if owner[i] == key[i] and (16+i >= width or owner[16+i] == key[16+i]))
        if lanes == mask:
            return err
        if first_only:
            break
    return ok

variants = [dict(ignored=2),dict(width=16),dict(first_only=True)]
counts = [0]*len(variants)
with open(sys.argv[2],'w') as f:
    for value in [0,165]:
        key = bytes([value])*20
        owners = [key]+[key[:i]+bytes([value^128])+key[i+1:] for i in range(20)]
        choices = list(product(range(4), owners))
        for length in range(3):
            for rows in product(choices, repeat=length):
                expected = project(key,rows)
                print(expected,value,*(str(t)+k.hex() for t,k in rows),file=f)
                for i,v in enumerate(variants):
                    counts[i] += project(key,rows,**v) != expected
assert all(counts)
print('mutants',variants,'mismatches',counts)
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
