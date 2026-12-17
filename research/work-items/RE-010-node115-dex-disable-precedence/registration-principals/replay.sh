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
md.detail = True
for start, stop in [(0x2c47671, 0x2c476ae), (0x2c47a67, 0x2c47a86),
                    (0x2c47afc, 0x2c47b33), (0x2c4802c, 0x2c480f2),
                    (0x2c48393, 0x2c483eb), (0x2c48585, 0x2c48655),
                    (0x2c48732, 0x2c487aa), (0x2c48861, 0x2c4889e),
                    (0x2c491d9, 0x2c49242), (0x2c46300, 0x2c4630d),
                    (0x2c463f4, 0x2c46437), (0x2c464a4, 0x2c46531),
                    (0x2c46675, 0x2c466dc)]:
    for op in md.disasm(data[start-4096:stop-4096], start):
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address + op.size == stop

def memory(buf, va, index):
    op = next(md.disasm(buf, va))
    m = op.operands[index]
    assert m.type == cs.x86.X86_OP_MEM
    return op.reg_name(m.mem.base), m.mem.disp, m.size

def check_chunks(sites, index, base, offset):
    chunks = []
    for va in sites:
        buf = bytearray(data[va-4096:va-4096+15])
        reg, disp, width = memory(buf, va, index)
        assert reg == base
        chunks.extend(range(disp-offset, disp-offset+width))
        op = next(md.disasm(buf, va))
        assert op.disp_size
        buf[op.disp_offset] ^= 1
        assert memory(buf, va, index) != (reg, disp, width)
    print(base, hex(offset), chunks)
    assert chunks == list(range(20))

check_chunks([0x2c48742, 0x2c48739, 0x2c48749, 0x2c4874d, 0x2c48750], 1, "rax", 0x70)
check_chunks([0x2c48767, 0x2c4876e, 0x2c48776, 0x2c4877e, 0x2c48789], 0, "rsp", 0x2bc)
check_chunks([0x2c480af, 0x2c480b6, 0x2c480be, 0x2c480c6, 0x2c480d1], 0, "rsp", 0x2bc)
for rcx, rdx in [(0x2c48882, 0x2c4888f), (0x2c491fd, 0x2c4920a)]:
    assert memory(data[rcx-4096:rcx-4096+15], rcx, 1) == ("rsp", 0x2bc+8, 8)
    assert memory(data[rdx-4096:rdx-4096+15], rdx, 1) == ("rsp", 0x48+8, 8)
print("displacement_mutations_detected=15/15")
PY
base=c5ad21c8a661c4f07678a996451b7bc72bd2a4d5
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'unresolved import .*AssetRegistration' "$dir/base.log"
sed 's/Existing(pdi), schema.deployer/Existing(pdi), *caller/' src/dex-registry/src/registry.rs >"$dir/src/dex-registry/src/registry.rs"
if test_registry "$dir" mutant >"$dir/mutant.log" 2>&1; then exit 1; fi
grep -E '(left|right): Ok\(AssetRegistration' "$dir/mutant.log"
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
echo "RE-010 registry replay passed"
