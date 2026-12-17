#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
mkdir -p work
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" --check
bash "$p/../sequence-duplicates/replay.sh" >work/outer-prior.log
grep -E 'target_sha256|^rustc |^Python |^GNU |^Capstone |^test result:|^mode comparisons|^keys|differences|^first|sequence.rs|Cargo.lock' work/outer-prior.log
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/outer-probe
work/outer-probe >work/outer-tags
readelf -wf "$b" | grep -E 'pc=0*(1e2e860|1ed1180|1d77cf0)\.' >work/outer-fdes
python3 - "$b" <<'PY'
import sys,capstone
from collections import Counter
data=open(sys.argv[1],"rb").read()
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
ins={}
for line in open("work/outer-fdes"):
    print(line.strip())
    a,z=[int(x,16) for x in line.split("pc=")[1].split("..")]
    for i in cs.disasm(data[a-4096:z-4096],a):
        if a==0x1ed1180 and i.address not in (0x1ed1953,0x1ed2a5b):
            continue
        ins[i.address]=i
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).strip())
    assert i.address+i.size==z
def imm(a,op):
    i=ins[a]
    assert i.mnemonic==op and i.operands[-1].type==capstone.CS_OP_IMM
    return i.operands[-1].imm
for a,op,dest in [(0x1ed1953,'call',0x1e2e860),(0x1ed2a5b,'call',0x1e2e860),
                  (0x1e2e8f0,'jne',0x1e2e90b),(0x1e2e8f9,'je',0x1e2eb25),
                  (0x1e2e905,'je',0x1e2eb0a),(0x1e2e920,'mov',1),
                  (0x1e2e925,'call',0x2b54560),(0x1e2e947,'call',0x1d77cf0),
                  (0x1e2e99a,'je',0x1e2e9f2),(0x1e2e99f,'jne',0x1e2ea1c),
                  (0x1d77d9e,'cmp',93),(0x1e2eb0a,'mov',24)]:
    assert imm(a,op)==dest
assert ins[0x1e2e8ff].mnemonic=='dec' and ins[0x1e2e93e].mnemonic=='inc'
rows=open('work/outer-tags').read().splitlines()
assert len(rows)==257 and all(len(r)==256 for r in rows)
mode=imm(0x1e2e8eb,'cmp')
prior=open('work/tuple-tags').read().splitlines()
for guard in (mode,mode^1):
    bad=0
    for m,row in enumerate(rows[:-1]):
        # Apply caller guard to independently probed inner tuple.
        expect='ZD'+prior[m][1:255].replace('D','T') if m==guard else prior[m].replace('D','T')
        bad+=sum(a!=b for a,b in zip(row,expect,strict=True))
    print('guard',guard,'cases',65536,Counter(''.join(rows[:-1])),'differences',bad)
    assert (bad==0)==(guard==mode)
mask=imm(0x1e2e898,'movabs')
opener=imm(0x1e2e8e2,'cmp')
for bits in (mask,mask^512):
    expected=''.join('W' if bits>>i&1 else 'O' if i==opener else 'E' for i in range(256))
    bad=sum(a!=b for a,b in zip(expected,rows[-1]))
    print('mask',hex(bits),'cases',256,Counter(rows[-1]),'differences',bad)
    assert bad==int(bits!=mask)
PY
