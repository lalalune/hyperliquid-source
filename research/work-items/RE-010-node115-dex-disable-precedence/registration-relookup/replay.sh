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
readelf -Wr "$b" | grep -E "^0*(64e6a68|64df9f8)"
base=8b96b890f103bbcb591bda74893eabfa5a5b00c1
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .resolve_registration_owner' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
import sys
from itertools import product
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, stop in [(0x2c46338,0x2c46393),(0x2c46531,0x2c465f5),(0x2c4684d,0x2c468c7),
                    (0x2c46baa,0x2c46c45),(0x446af70,0x446b02a)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        ops[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop
def imm(a):
    assert ops[a].operands[-1].type == cs.CS_OP_IMM
    return ops[a].operands[-1].imm
for a,slot in [(0x2c46354,0x64e6a68),(0x2c4654d,0x64e6a68),(0x446afe2,0x64df9f8)]:
    assert a + ops[a].size + ops[a].operands[0].mem.disp == slot
assert imm(0x2c46565) == 0x2c4684d
assert imm(0x2c46581) == 0x2c465e1 and imm(0x2c465db) == 0x2c46baa
assert ops[0x2c4636f].operands[1].mem.disp == ops[0x2c46baa].operands[1].mem.disp == 0x50
assert imm(0x446afc8) == imm(0x446afd6) == imm(0x446afea) == 0x446afb0
ok,miss,wrong = map(imm,[0x446b00b,0x446b011,0x2c465e1])
assert ok == imm(0x2c46558)
mask = imm(0x2c465d5)
def project(name,rows,reverse=False,width=20,index=False):
    if name == '-':
        return wrong,0
    for pos,(short,lane) in (reversed(rows) if reverse else rows):
        if len(short) != len(name) or short != name:
            continue
        bits = sum(1<<i for i in range(16)
                   if lane != i and (i+16 >= width or lane != i+16))
        if bits != mask:
            return wrong,0
        return ok,pos if index else pos+10
    return miss,0

changes = [0]*3
n = 0
with open(sys.argv[2],'w') as f:
    for name,a,b in product(['-','abc','abd','ab','abcd'],['abc','abd','ab'],['abc','abd','ab']):
        for i,j in product(range(21),repeat=2):
            rows = [(1,(a,i)),(2,(b,j))]
            expected = project(name,rows)
            print(*expected,name,a,i,b,j,file=f)
            n += 1
            for k,v in enumerate([dict(reverse=True),dict(width=16),dict(index=True)]):
                changes[k] += project(name,rows,**v) != expected
assert all(changes)
print('cases',n,'mutant differences',changes)
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc -O --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
