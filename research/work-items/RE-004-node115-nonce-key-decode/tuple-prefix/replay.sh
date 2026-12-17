#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc +1.95.0 -V
python3 -V
readelf -v | head -1
sha256sum "$c"/{Cargo.toml,Cargo.lock,lib.rs,quoted.rs,tuple.rs} src/node115-nonce-{text,ring}/src/lib.rs
python3 -B "$p/../verify.py"
opts=(--locked --offline --manifest-path "$c/Cargo.toml" --features tuple)
cargo +1.95.0 test -q "${opts[@]}"
cargo +1.95.0 test -q "${opts[@]}" --release
cargo +1.95.0 clippy -q "${opts[@]}" --all-targets -- -D warnings
cargo +1.95.0 build -q "${opts[@]}" --release
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/tuple-probe
work/tuple-probe >work/tuple-tags
readelf -wf "$b" | grep -E 'pc=0*(1ddf3b0|1dbe700|1d77cf0|1e29f50|2923da0)\.' >work/tuple-fdes
python3 - "$b" <<'PY'
import sys,capstone
from collections import Counter
print("Capstone",capstone.__version__)
data=open(sys.argv[1],"rb").read()
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
ins={}
for line in open("work/tuple-fdes"):
    print(line.strip())
    a,z=[int(x,16) for x in line.split("pc=")[1].split("..")]
    for i in cs.disasm(data[a-4096:z-4096],a):
        ins[i.address]=i
        if a in (0x1ddf3b0,0x1dbe700,0x1d77cf0) or 0x1e29fcf<=i.address<=0x1e29ff8 or i.address==0x2923daf:
            print(hex(i.address),i.bytes.hex()," ".join((i.mnemonic,i.op_str)).rstrip())
    assert i.address+i.size==z
for addr,dest in [(0x1ddf4b9,0x1dbe700),(0x1ddf50d,0x1e3e180),(0x1ddf5d1,0x1dbe700),
                  (0x1ddf606,0x2923da0),(0x2923daf,0x1e29f50),(0x1ddf548,0x1d77cf0)]:
    assert ins[addr].mnemonic=="call" and ins[addr].operands[0].imm==dest
def guard(a):
    rows=[i for k,i in ins.items() if a<=k<a+32]
    assert [i.mnemonic for i in rows]==['cmp','jne','movzx','test','je','dec','mov','je']
    assert rows[1].operands[0].imm==a+32
    assert [rows[j].op_str for j in [2,3,5,6]]==['ecx, byte ptr [r14 + 0x49]','cl, cl','cl','byte ptr [r14 + 0x49], cl']
    return rows[0].operands[1].imm
outer,inner=guard(0x1ddf478),guard(0x1e29fd8)
actual=''.join(open("work/tuple-tags").read().split())
assert len(actual)==65536
print("Rust tags",Counter(actual))
for o,h,expected in [(outer,inner,0),(outer^1,inner,5),(outer,inner^1,3)]:
    def outcome(m,d):
        if m==o:
            if d<2:return "ZD"[d]
            d-=1
        return "XL"[d] if m==h and d<2 else "S"
    bad=[(m,d) for m in range(256) for d in range(256) if outcome(m,d)!=actual[256*m+d]]
    print("mode comparisons",o,h,"differences",bad)
    assert len(bad)==expected
PY
