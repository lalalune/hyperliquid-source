#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(2c47660\|2a8a770\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
base=bdff81bce1284c9b5b4bdf698ff15d81d9574725
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .check_creation_class' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
from itertools import product
import sys
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, stop in [(0x2c462b8,0x2c4630d), (0x2c464a4,0x2c464b7),
                    (0x2c46675,0x2c466f9), (0x2c4693c,0x2c4696e),
                    (0x2c46a91,0x2c46a9d), (0x2a8a770,0x2a8a887)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        ops[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop
def at(a, name):
    op = ops[a]
    assert op.mnemonic == name
    return op.operands[-1].imm
assert at(0x2c464b1,'jne') == 0x2c46675
assert at(0x2c466b6,'je') == 0x2c46957
assert at(0x2c466d7,'call') == 0x2a8a770
assert ops[0x2c466dc].operands[1].mem.disp == 60
assert at(0x2c466e2,'jne') == 0x2c4693c
assert at(0x2c466f4,'jmp') == 0x2c4694c
assert at(0x2c46951,'je') == 0x2c46a91
assert ops[0x2c4693e].mnemonic == 'setb'
assert ops[0x2c46946].mnemonic == 'or'
special = at(0x2c466e0,'cmp')
cut = at(0x2c4693c,'cmp')
error = at(0x2c46a91,'mov')
first = ops[0x2c466ed].operands[0].mem.disp
second = ops[0x2c46946].operands[1].mem.disp
assert at(0x2c466ed,'cmp') == 0
def project(c, a, b, key=special, threshold=cut, x=first, y=second):
    mem = {0x7b8:a, 0x7b9:b}
    if c == key:
        zf = mem[x] == 0
    else:
        al = int(c < threshold)
        zf = (al | mem[y]) == 0
    return error if zf else 0
cases = list(product(range(256), [0,1,2,128,255], [0,1,2,128,255]))
with open(sys.argv[2], 'w') as f:
    for case in cases:
        print(*case, project(*case), file=f)
for mutation in [dict(key=special+1),dict(threshold=cut-1),dict(x=second,y=first)]:
    count = sum(project(*c) != project(*c, **mutation) for c in cases)
    assert count
    print('mutant',mutation,count,'of',len(cases))
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
