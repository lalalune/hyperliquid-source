#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(2c47660\|2c4e2c0\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep '^0*64e6a68'
base=e31c2430ad7971d40530339c08c849d07e495c0e
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .check_helper_prefix' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
from itertools import product
import sys
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, stop in [(0x2c487aa, 0x2c488b2), (0x2c49135, 0x2c49256),
                    (0x2c46270, 0x2c4635a), (0x2c463db, 0x2c46452),
                    (0x2c46712, 0x2c46811), (0x2c4e2c0, 0x2c4e330),
                    (0x2c4e52c, 0x2c4e53e)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        ops[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop

def immediate(va, mnemonic):
    op = ops[va]
    assert op.mnemonic == mnemonic
    return op.operands[-1].imm

bound = immediate(0x2c462c0, "movabs")
limit_error = immediate(0x2c462f7, "mov")
absent = immediate(0x2c463e2, "cmp")
context_error = immediate(0x2c4e326, "mov")
success = immediate(0x2c4e31c, "mov")
assert ops[0x2c462cd].mnemonic == "seta"
assert ops[0x2c462d0].op_str == "al, bl"
assert ops[0x2c463f0].mnemonic == "cmovne"
assert immediate(0x2c46332, "jne") == 0x2c463db
assert immediate(0x2c4e307, "je") == 0x2c4e318
assert immediate(0x2c4e310, "je") == 0x2c4e326
assert immediate(0x2c4e316, "je") == 0x2c4e330
assert immediate(0x2c46323, "mov") == 1
assert immediate(0x2c46432, "call") == 0x2c4e2c0

def result(case, threshold, tag, reverse=False):
    flag, value, state, caller = case
    al = int(value > threshold) & (flag & 255)
    if al == 1:
        return limit_error
    mask = 0
    for i in range(16):
        if caller[i] == 0 and (i >= 4 or caller[i+16] == 0):
            mask |= 1 << i
    if (mask == 65535) != reverse:
        return success
    return context_error if state == tag else success

maximum = (1 << 64) - 1
addresses = [bytes(20)] + [bytes(1 << (i % 8) if j == i else 0 for j in range(20)) for i in range(20)]
cases = list(product([0, 1, 2, 3, 256, maximum],
                     [0, bound-1, bound, bound+1, 1 << 63, maximum],
                     [0, 1, 2, 3, 258, 0xffffffff], addresses))
with open(sys.argv[2], "w") as f:
    for case in cases:
        print(*case[:3], case[3].hex(), result(case, bound, absent), file=f)
for mutant in [(bound+1, absent), (bound, absent+1), (bound, absent, True)]:
    mismatches = sum(result(c, *mutant) != result(c, bound, absent) for c in cases)
    assert mismatches
    print("mutant", mutant, "mismatches", mismatches, "of", len(cases))
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
