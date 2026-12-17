"""Static basic-block projection of the ready caller. No native execution."""
import hashlib
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v
sys.path.insert(0, str(root/'research/work-items/RE-012-node115-local-status-round'))
from projection import path
from bole_rate115 import Machine, HEAP_BASE, RAX, RBX, RBP, R15, load_image

im = load_image()
elf = v.Elf(im.blob)
print(v.DIGEST, v.capstone.__version__)
_, fdes, _ = v.fde_extents(im.blob)
bounds = {f['start']: f['end'] for f in fdes}
code = {}
from projection import F, SP, S, V, RSP, RSI
from bole_rate115 import RDI, R12
for start in (0x2af45f0,0x2ad7140,0x2b67e50,0x27013e0,0x232b9b0,0x2cd8270):
    end = bounds[start]
    print('FDE',hex(start),hex(end),'file',hex(elf.off(start)),
          hashlib.sha256(elf.read(start,end-start)).hexdigest())
    code.update(v.decode(elf,start,end))
from projection import RDX
for lo,hi in [(0x2af4ce0,0x2af4d0c),(0x2ad7173,0x2ad71b6),
              (0x2ad7c98,0x2ad7e75),(0x2ad7f2a,0x2ad800d),
              (0x2b67ec3,0x2b67f2d),(0x2b6804e,0x2b680a3),(0x2b6841e,0x2b684bA),
              (0x27013ee,0x270140a),(0x2701486,0x2701495),
              (0x232b9b0,0x232ba2f),(0x2cd8270,0x2cd82c7),
              (0x2b686da,0x2b687ac),(0x2b68885,0x2b688b9),
              (0x2ad84ed,0x2ad8521),(0x2ad872b,0x2ad8770),
              (0x2ad87fc,0x2ad886e),(0x2ad888d,0x2ad88b9),(0x2ad8dc1,0x2ad8dfc)]:
    for pc in sorted(a for a in code if lo<=a<hi):
        i=code[pc]
        print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
assert elf.table(0x603ef0,1)==[0x2ad718c]
assert elf.table(0x604ac4,1)==[0x2b67edf]
assert elf.slot(0x64df508)==('import','memcpy')
print(elf.slot(0x64e0f70))
print([hex(a) for a in elf.table(0x603fac,6)])
for pc,dst in [(0x2af4d07,0x2ad7140),(0x2ad7ff7,0x2b67e50),
               (0x2b6846e,0x27013e0),(0x2701490,0x232b9b0),
               (0x232ba08,0x2cd8270),(0x2b687a7,0x2b788e0),
               (0x2b688b4,0x26fe940)]:
    assert code[pc].operands[0].imm==dst

def project(patch):
    m=Machine(im,patch)
    r,w,g=m.regs,m.memory.write,m.memory.read
    r[RSP]=SP-0x2000
    r[RBX]=F
    path(m,0x2af4ce0,0x2af4cf0)
    child=F+code[0x2af4cf0].disp
    r[RBX]=child
    path(m,0x2ad7190,0x2ad7198)
    w(child+0x50,4,0x040200c0)
    w(child+0x57,1,2)
    path(m,0x2ad7c98,0x2ad7d06)
    seconds=m.xmm[0]
    path(m,0x2ad7d44,0x2ad7d66)
    # The 0x4e0 copy starting at child+98 moves into the 0x550
    # aggregate after its 0x70 timer prefix. Only project the used fields.
    base=child+code[0x2ad7fe5].disp
    for off in (0x208,0x215,0x217):
        w(base+off-code[0x2ad7d88].disp+code[0x2ad7f2a].disp-code[0x2ad7fc8].disp,4,g(child+off,4))
    r[RBX]=base
    path(m,0x2b67edf,0x2b68069)
    path(m,0x2b6841e,0x2b68425)
    w(S,8,r[RSI])
    r[RSI],r[RDI],r[RDX]=S,S+0x10,S+0x100
    w(S+0x110,8,3)
    w(S+0x118,8,V)
    path(m,0x2cd8277,0x2cd82c7)
    r[RBX]=base
    path(m,0x2b686da,0x2b68720)
    return (hex(g(base+0x1e4,4)),g(base+0x76,2),hex(seconds),
            bytes(g(V+i,1) for i in range(g(S+0x120,8))).hex(),g(base+0x218,8))
assert elf.slot(0x64e0f70)==('relative',0x15ed960)
for a in [0x459718,0x4593d0,0x607018,0x605820,0x605872]:
    print(hex(a),elf.read(a,16).hex())
base=project({})
print('endpoint, seconds bits, greeting, limit',base)
assert base==('0x40200c0',4001,'0x404e000000000000','010000',4000000000)
for a in [0x2af4ce8,0x2af4cef,0x2ad7cfc,0x2cd82b8,0x2b686fe,0x2ad7d52,0x2ad7d51]:
    old=elf.read(a,1)[0]
    changed=project({a:old^1})
    print(hex(a),hex(old),changed)
    assert (changed==base)==(a==0x2ad7d52)

for addr,slot in [(0x2ad7d9e,0x64df508),(0x2ad7dfa,0x64df508),
                  (0x2ad7f3a,0x64df508),(0x2ad7e47,0x64e0f70)]:
    i=code[addr]
    assert addr+i.size+i.disp==slot
assert all(code[a].operands[1].imm==0x4e0 for a in (0x2ad7d96,0x2ad7ded,0x2ad7f41))
assert code[0x2ad7fd0].operands[1].imm==0x550
assert code[0x2ad7de5].disp==code[0x2ad7f32].disp
assert code[0x2ad7fc1].disp==code[0x2ad7fe5].disp
assert elf.table(0x603fac,6)==[0x2ad8521,0x2ad88a0,0x2ad8894,0x2ad889b,0x2ad888d,0x2ad88a7]
assert code[0x2ad8dc1].operands[0].imm==0x452aab0
def gates(patch):
    result=[]
    for left,right in [(0,1),(1,0),(1,1)]:
        m=Machine(im,patch)
        m.regs[RAX]=left
        a=path(m,0x2ad8848,0x2ad88b1,0x2ad884c)
        if a==0x2ad88b1:
            result.append('left rejected')
            continue
        m.regs[RAX]=right
        b=path(m,0x2ad886a,0x2ad88b1,0x2ad886e)
        result.append('right rejected' if b==0x2ad88b1 else 'continue')
    return result

print('quorum',gates({}))
assert gates({})==['left rejected','right rejected','continue']
for pc in (0x2ad884a,0x2ad886c):
    bad=gates({pc:elf.read(pc,1)[0]^1})
    print('inverted',hex(pc),bad)
    assert bad!=gates({})
