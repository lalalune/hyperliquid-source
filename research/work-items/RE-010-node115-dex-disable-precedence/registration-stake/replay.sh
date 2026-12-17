#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(2c47660\|2c59480\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
base=a3e7614aa8f01d77edf424d5b6fd5420439e017b
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .check_registration_stake' "$dir/base.log"
python3 - "$b" <<'PY'
import sys
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, stop in [(0x2c46270,0x2c462bd),(0x2c46300,0x2c4630d),
                    (0x2c464a4,0x2c46531),(0x2c468c7,0x2c4693c),
                    (0x2c46968,0x2c469f2),(0x2c46b26,0x2c46baa),
                    (0x2c59480,0x2c594a7)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        ops[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop

for call, skip, error, end in [(0x2c4651c,0x2c464ec,0x2c468c7,0x2c46927),
                               (0x2c469dd,0x2c469b0,0x2c46b26,0x2c46b86)]:
    assert ops[skip].mnemonic == 'je' and ops[skip].operands[0].imm == call+21
    assert ops[call].mnemonic == 'call' and ops[call].operands[0].imm == 0x2c59480
    assert ops[call+10].op_str == 'eax, 0x1a2'
    assert ops[call+15].mnemonic == 'jne' and ops[call+15].operands[0].imm == error
    # Track the source offset of each output byte including overlapping stores.
    regs = {'ax':[0,1]}
    out = [None]*112
    for a,op in ops.items():
        if error <= a < end:
            dst,src = op.operands
            if dst.type == cs.CS_OP_REG:
                assert op.reg_name(src.mem.base) == 'rsp'
                i = src.mem.disp - 0x30
                regs[op.reg_name(dst.reg)] = list(range(i,i+src.size))
            else:
                assert op.reg_name(dst.mem.base) == 'r12'
                i = dst.mem.disp
                out[i:i+dst.size] = regs[op.reg_name(src.reg)]
    assert out == list(range(112))
    print(hex(call), 'identity copy',len(out))
assert ops[0x2c46517].op_str == 'ecx, 4'
assert ops[0x2c469db].mnemonic == 'xor' and ops[0x2c469db].op_str == 'ecx, ecx'
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc -O --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare"
