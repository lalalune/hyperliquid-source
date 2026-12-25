"""Read target FDEs as data and compare local Rust position handling."""
import sys, hashlib
from pathlib import Path
here=Path(__file__).parent
sys.path.insert(0,str(here.parent/'json-unit-value'))
from replay import body, compare

pos=body(0x5c56920)
lf=pos[0x5c56944].operands[-1].imm
assert lf==pos[0x5c56986].operands[-1].imm==10
assert pos[0x5c56990].mnemonic=='inc' and pos[0x5c56995].mnemonic=='sub'
for start,peek,current in [(0x1d76380,0x1d75420,0x1d77b20),(0x3ef2440,0x3ef1a90,0x3ef3450)]:
    c=body(start)
    def imm(offset):
        return c[start+offset].operands[-1].imm
    assert imm(0x5a)==peek and imm(0x13c)==current
    assert imm(0x177)==start+0x131
    assert imm(0x13)==start+0x128 and imm(0x6c)==start+0x16e
    assert imm(0x46)==imm(0x16e)==13 and imm(0x128)==5
    assert c[start+0x25].op_str=='qword ptr [rsi + 0x28], r8'
    assert imm(0x29)==48 and imm(0x3e)==10
    p=body(peek)
    q=body(current)
    assert p[peek+0x11].op_str=='rdx' and p[peek+0x11].mnemonic=='inc'
    assert p[peek+0x1f].mnemonic=='cmovae'
    assert p[peek+0x26].op_str==q[current+0x16].op_str=='0x5c56920'
    inputs=[]
    def model(prefix,x,look=1,extra=0,delimiter=lf):
        i=len(prefix)+bool(x)
        if not x:
            code,end=imm(0x128),i
        elif x[0]==imm(0x29) and len(x)>1 and 0<=x[1]-imm(0x29)<imm(0x3e):
            code,end=imm(0x46),i+look
        elif 48<=x[0]<=57:
            return f'ok {i}'
        else:
            code,end=imm(0x16e),i+extra
        part=(prefix+x)[:end]
        sep=bytes([delimiter])
        return f'{code} {part.count(sep)+1} {len(part)-1-part.rfind(sep)} {i}'
    cases=[]
    for base in ('','é','a\r\n','\n\né\r'):
        pre=(base+'{"Na": ').encode()
        for t in [chr(i) for i in range(128)]+['é','🦀']:
            x=t.encode()
            cases.append((pre,b'0'+x+b'}'))
            cases.append((pre+b'-',x+b'}'))
        cases.append((pre+b'-',b''))
    inputs=[(a+b).hex() for a,b in cases]
    rows=[model(*x) for x in cases]
    for change in [dict(look=0),dict(extra=1),dict(delimiter=13)]:
        diff=sum(model(*x,**change)!=y for x,y in zip(cases,rows))
        assert diff
        print(change,diff)
    for lines in (inputs,rows):
        print(hashlib.sha256(('\n'.join(lines)+'\n').encode()).hexdigest())
    compare(inputs,rows,here/'probe.rs','dex-mag-position')
