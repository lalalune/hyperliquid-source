"""Reuse the update heap, then replace the winning key before funding."""
from pathlib import Path

parent = Path(__file__).resolve().parents[1] / 'update-settlement' / 'probe.py'
# Carry forward the checked synthetic heap construction and machine hooks.
prefix, sep, _ = parent.read_text().partition('scope=dict(vars(s)')
assert sep
exec(prefix)
print('leverage FDE', *map(hex,img.exact_fde(0x44831a0)))


def replacements():
    for i in range(32):
        n = 64 + i%2
        rows = [(k,(i//2)%2,100+k,10 if not k else -1,-3,4,5) for k in range(n)]
        yield [s.double(0.5)]*4,[20]*4,[s.MIN]*4,[(100,rows)]


replace('restrict=20<=ordinal<620 and ordinal%3==0','restrict=False')
replace('if ordinal%4<2:', 'if True:')
replace('leverage=ordinal%2', '''leverage=[0,1,7,0xffffffff][ordinal//4%4]
        prior=0 if leverage else 7''')
replace('leverage if stale is None else 7','7')
replace('key=(0,1,3,0,n-1,2)[ordinal//3%6]', 'key=0')
replace('hit=ordinal%3==2','hit=False')
replace('put(incoming,(leverage<<32)|mode,isolated,size,*acc)',
        'put(incoming,(prior<<32)|(1-mode),77,-9,8,7,6)')
replace('        accounts()', '''        assert previous==[2]
        put(incoming,(leverage<<32)|(ordinal//2%2),100,10,-3,4,5)
        assert cpu.run(0x3cd9410,{x.RDI:old,x.RSI:current,x.RDX:0,x.RCX:incoming})==old
        assert mem.read(old+4,4)==prior and signed(old+16)==-9
        assert list(locate(mem,current))==pairs
        accounts()''')
start=source.index('            if stale is None or str(exc)')
source=source[:start]+'''            if str(exc)!="division by zero at 0x44833fd":
                raise
            fault=1
        else:
            assert res==OUT
            fault=0
        assert selected==[0] and chosen==[0]
        addr=slots[0]
        yield fields([n,ordinal//2%2,prior,leverage,head]),fields([
            tree,int(mem.read(addr+4,4)==0),fault,
            mem.read(row+0x30,4),signed(secondary+0x48),signed(current+0x48),
            signed(addr+8),signed(total_entry(0)+8),mem.read(CH+0x138,8),
            *(signed(addr+j*8) for j in (3,4,5))])

'''
scope=dict(vars(s),examples=replacements,locate=locate)
exec(source,scope)
interpret=scope['interpret']
coverage=Counter()
ref=list(interpret(img,coverage=coverage))
print('entries',[(hex(k),v) for k,v in sorted(coverage.items())])
for inputs,out in ref:
    print('input',inputs)
    print('target',out)
for at,old,new in [(0x4204004,0x74,0x75),(0x4203e96,1,2),(0x4203fa9,0x29,1)]:
    assert img.blob[img.offset(at)]==old
    i=next(i for i,row in enumerate(interpret(img,{at:new})) if row!=ref[i])
    print('detected',hex(at),old,new,i)
