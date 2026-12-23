"""Read target FDEs as data. Execute only the separate Rust probe."""
from pathlib import Path
import sys, struct
here = Path(__file__).parent
sys.path.insert(0,str(here.parent/'json-unit-value'))
from replay import body, compare, img

cases = [bytes([x])+b'!' for x in range(128) if x not in b'n \t\r\n']
for word in (b'true', b'false'):
    cases.extend(word[:n] for n in range(1,len(word)+1))
    for j in range(1,len(word)):
        cases.extend(word[:j]+bytes([x])+word[j+1:]+b'}' for x in range(128))

for caller,a in [(0x1e3e7c0,0x1d76fd0),(0x3fd2750,0x3ef2ab0)]:
    call=body(caller)[caller+0x107]
    assert call.mnemonic=='call' and call.op_str==hex(a)
    code=body(a)
    def ins(off):
        return code[a+off]
    def imm(off):
        return ins(off).operands[-1].imm
    lea=ins(0x37)
    base=lea.address+lea.size+lea.disp
    raw=img.read(base,4*(imm(0x2e)+1))
    targets={-ins(0x2a).disp+j:base+x-a for j,x in enumerate(struct.unpack('<33i',raw))}
    print('table',hex(base),raw.hex(),targets)
    assert set(targets.values())=={0x2a2,0x48,0x147,0x1bb,0x27d,0x286}
    literals={}
    for start in [0x48,0x147]:
        seq=[i for addr,i in code.items() if a+start<=addr<a+(0xe0 if start==0x48 else 0x1bb)]
        suffix=bytes(i.operands[-1].imm for i in seq if i.mnemonic=='cmp' and i.op_str.startswith(('al,','r10b,')))
        assert sum(i.op_str.startswith('qword ptr [rdi + 0x28],') for i in seq)==len(suffix)+1
        for op,dest in [('jae',0x225),('jne',0x273)]:
            assert [i.operands[0].imm-a for i in seq if i.mnemonic==op]==[dest]*len(suffix)
        literals[start]=(suffix,seq[-2].operands[-1].imm)
    print('boolean suffixes and words',literals)
    assert imm(0xe0)==34 and imm(0x23a)==45 and imm(0x2a2)==208
    assert all(ins(o).op_str=='qword ptr [rdi + 0x28], rcx' for o in [0xf3,0x249])
    assert imm(0x2c0)==1 and ins(0x25b).op_str=='edx, edx'
    assert imm(0x25d)==imm(0x2c5)
    def oracle(s,consume=True,swap=False):
        x=s[0]
        dest=targets.get(x,0xe0)
        if dest in literals:
            suffix,tag=literals[dest]
            for j,b in enumerate(suffix,1):
                if j==len(s): return imm(0x225),j
                if s[j]!=b: return imm(0x273),j+consume
            return tag^(256 if swap else 0),len(suffix)+1
        if dest in (0x27d,0x286): return imm(dest+3),0
        assert dest in (0xe0,0x2a2)
        if dest==0xe0 and x==imm(0xe0): return -imm(0x135),1
        if dest==0xe0 and x==imm(0x23a): return -2,1
        if (x+imm(0x2a2))%256<imm(0x2a6): return -1,0
        return -imm(0x2d8),0
    expected=[oracle(s) for s in cases]
    for change in [dict(consume=False),dict(swap=True)]:
        errors=sum(oracle(s,**change)!=e for s,e in zip(cases,expected))
        print(change,errors)
        assert errors
    compare([s.hex() for s in cases],['%d %d'%r for r in expected],here/'probe.rs','md-diag')
