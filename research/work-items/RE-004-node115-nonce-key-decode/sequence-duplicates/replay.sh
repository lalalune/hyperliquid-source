#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
bash "$p/../tuple-prefix/replay.sh" >work/tuple-current.log
grep -E 'target_sha256|^rustc |^Python |^GNU |^Capstone |^test result:|^mode comparisons|^0x1ddf3cc |^0x1ddf405 |^0x1ddf6e6 ' work/tuple-current.log
sha256sum "$c"/{sequence.rs,lib.rs,tuple.rs,Cargo.lock,Cargo.toml}
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/sequence-probe
work/sequence-probe >work/sequence-tags
readelf -wf "$b" | grep -E 'pc=0*(2b54560|2b6c660|26eeb60|1dbe700|1ddf3b0)\.' >work/sequence-fdes
python3 - "$b" <<'PY'
import sys,capstone
from collections import Counter
data=open(sys.argv[1],"rb").read()
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
ins={}
for line in open("work/sequence-fdes"):
    print(line.strip())
    a,z=[int(x,16) for x in line.split("pc=")[1].split("..")]
    for i in cs.disasm(data[a-4096:z-4096],a):
        ins[i.address]=i
        if a!=0x1ddf3b0:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).strip())
    assert i.address+i.size==z
def imm(addr,op):
    i=ins[addr]
    assert i.mnemonic==op
    return i.operands[-1].imm
for addr,op,dest in [(0x2b54606,'call',0x1ddf3b0),(0x1ddf3cc,'call',0x1dbe700),
                     (0x2b5461b,'je',0x2b54732),(0x2b5464e,'je',0x2b547fd),
                     (0x2b546a7,'call',0x2b6c660),(0x2b6c7ea,'call',0x26eeb60),
                     (0x26eec5c,'jne',0x26eebf0),(0x26eec5e,'jmp',0x26eee62),
                     (0x2b546ba,'jo',0x2b54600),(0x2b5472b,'call',0x2e324f0)]:
    assert imm(addr,op)==dest
message=bytearray(imm(0x2b546d6,'mov'))
for a,off in [(0x2b546ee,5),(0x2b546fc,0)]:
    message[off:off+8]=imm(a,'movabs').to_bytes(8,'little')
assert message==b'duplicate key'
print("overlapping stores",message.decode())
assert imm(0x26eec26,'shl')==6
assert [ins[a].mnemonic for a in (0x26eec35,0x26eec45,0x26eec49,0x26eec4d)]==['pcmpeqb','pcmpeqb','pand','pmovmskb']
lo,hi=[ins[a].operands[1] for a in (0x26eec2f,0x26eec3f)]
assert (lo.mem.disp,hi.mem.disp,lo.size,hi.size)==(40,56,16,4)
assert lo.size+hi.size==imm(0x2b6c6bd,'mov')
rows=open('work/sequence-tags').read().splitlines()
assert len(rows)==22 and all(len(row)==256 for row in rows)
print('keys',Counter(''.join(rows[:20])))
for width,mask,count in [(hi.size,imm(0x26eec55,'cmp'),0),(3,65535,255),(4,65534,530)]:
    bad=0
    for index in range(20):
        for byte in range(256):
            key=bytearray(20)
            key[index]=byte
            # MOVD clears the upper twelve lanes on both sides.
            tail=key[lo.size:lo.size+width].ljust(lo.size,b'\0')
            bits=sum((1<<k) for k in range(lo.size) if key[k]==tail[k]==0)
            bad+=rows[index][byte]!=('D' if bits==mask else 'S')
    print("tail bytes",width,"mask",hex(mask),"differences",bad)
    assert bad==count
space=imm(0x1dbe725,'movabs')
end=imm(0x1dbe77d,'cmp')
comma=imm(0x1dbe799,'cmp')
for first,row in enumerate(rows[20:]):
    expected=''.join('1' if (space>>i)&1 else '0' if i==end else 'T' if first else 'C' if i==comma else 'E' for i in range(256))
    print("first",first,Counter(row),"equal",row==expected)
    assert row==expected
PY
