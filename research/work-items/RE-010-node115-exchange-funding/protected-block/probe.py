"""Interpret the protected update and funding pass on one synthetic heap."""
import inspect
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img=v.elf.load_image(expected=v.TARGET)
print('node115',v.TARGET)
for va in (0x447df40,0x42019b0,0x4206f70,0x44831a0,0x3914040,0x44770f0,0x4203d00):
    print('FDE',*map(hex,img.exact_fde(va)))

def cases():
    for i in range(16):
        yield [0x3eea36e2eb1c432c],[1000000],[5],[
            (100,[(0,i%2,120,3,2,3,4)]),(100,[(0,1,100,-2,0,0,0)])]

source=inspect.getsource(s.interpret)
def edit(a,b):
    global source
    assert source.count(a)==1,a
    source=source.replace(a,b)

edit('if ordinal > 1:', 'if False:')
edit('leverage=ordinal%2','leverage=(0,19,20,21)[ordinal//2%4]')
edit('if ordinal%4<2:', 'if True:')
edit('leverage if stale is None else 7','7')
edit('self.regs[x.RCX]==0','self.regs[x.RCX]==20')
edit('        accounts()', '''        phase="protect"
        selected.append(0)
        dest=pos_entry(0,0)+8
        mem.write(dest+56,4,3)
        ctx=BASE+0x700
        mem.put_bytes(ctx,bytes([1])*20)
        put(ctx+24,CH+0xa8)
        put(ctx+32,ctx+40,20)
        cpu.run(0x42019b0,{x.RDI:account(0),x.RSI:0,x.RDX:0,x.RCX:CH+0xf0,
            x.R8:ctx,x.R9:account(0)+0x48},stack=(ctx+32,0))
        assert chosen==[0]
        chosen.clear()
        selected.clear()
        accounts()''')
source=source[:source.index('        check(notified==')]+'''
        assert res==OUT and selected==[0] and chosen==[0]
        yield fields([ordinal%2,leverage]),fields([
            mem.read(dest,4),mem.read(dest+4,4),mem.read(dest+56,4),
            mem.read(row+48,4),signed(secondary+72),
            signed(account(0)+72),signed(dest+8),signed(pos_entry(1,0)+16),
            *(signed(dest+j*8) for j in (3,4,5)),observed_totals[0]])
'''
scope=dict(vars(s),examples=cases)
exec(source,scope)
run=scope['interpret']
ref=list(run(img))
for i,o in ref:
    print('input',i)
    print('target',o)
for at,old,new in [(0x4201c36,0x77,0x73),(0x4201c49,1,0x29),(0x4201c67,50,49)]:
    assert img.blob[img.offset(at)]==old
    mismatch=next(i for i,r in enumerate(run(img,{at:new})) if r!=ref[i])
    print('detected',hex(at),old,new,mismatch)
