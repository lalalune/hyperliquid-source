"""Static #115 occupied protected update, stopping at the failure block."""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print("node115", v.TARGET)
for va in (0x447df40, 0x42019b0, 0x4206f70, 0x3ccaf90, 0x3f15db0, 0x44831a0):
    print("FDE", *map(hex, img.exact_fde(va)))

low = -(1 << 63)
vectors = [(mode, lev, size, total)
           for mode, lev in ((0, 0), (1, 19), (0, 20), (1, 20), (1, 21))
           for size, total in ((low, 8), (-3, low), (4, low+3), (0, low),
                               (3, low+3), (3, 5), (-low-1, -8), (low+1, -low-1))]

def cases():
    for mode, lev, size, total in vectors:
        yield [0], [1], [total], [(100, [(0, mode, 120, size, 2, 3, 4)])]

# Reuse the parent heap and real lookup implementations through setup.
source = inspect.getsource(s.interpret).split('        phase="setup"')[0]
def edit(a, b):
    global source
    assert source.count(a) == 1
    source = source.replace(a, b)

edit('leverage=ordinal%2', 'mode, leverage, size, total = vectors[ordinal]')
edit('if ordinal%4<2:', 'if True:')
edit('leverage if stale is None else 7','7')
edit('self.regs[x.RCX]==0','self.regs[x.RCX]==20')
edit('self.at = row.va', '''self.at = row.va
            if row.va == 0x42070df:
                raise ArithmeticError(row.va)
            if row.va == 0x4206f70:
                assert self.regs[x.RSI] == self.regs[x.RDX] == size % (1<<64)
                assert self.regs[x.R8] == CH+0xf0''')
source += '''
        phase="protect"
        selected.append(0)
        dest=pos_entry(0,0)+8
        mem.write(dest+56,4,3)
        ctx=BASE+0x700
        mem.put_bytes(ctx,bytes([1])*20)
        put(ctx+24,CH+0xa8)
        put(ctx+32,ctx+40,20)
        fault=0
        try:
            cpu.run(0x42019b0,{x.RDI:account(0),x.RSI:0,x.RDX:0,x.RCX:CH+0xf0,
                x.R8:ctx,x.R9:account(0)+0x48},stack=(ctx+32,0))
        except ArithmeticError as exc:
            assert exc.args == (0x42070df,)
            fault=1
        assert chosen==[0]
        yield fields(vectors[ordinal]),fields([fault, signed(total_entry(0)+8),
            mem.read(dest,4),mem.read(dest+4,4),mem.read(dest+56,4),
            signed(account(0)+72),mem.read(row+48,4),signed(secondary+72)])
'''
scope = dict(vars(s), examples=cases, vectors=vectors)
exec(source, scope)
run = scope['interpret']
ref = list(run(img))
for i, o in ref:
    print('input', i)
    print('target', o)
for at, old, new in [(0x420700c,0x29,0x01),(0x420702a,0x01,0x29),
                     (0x4207000,0x88,0x89),(0x4201c36,0x77,0x73),
                     (0x4201c67,50,49)]:
    assert img.blob[img.offset(at)] == old
    mismatch = next(i for i,r in enumerate(run(img,{at:new})) if r != ref[i])
    print('detected',hex(at),old,new,mismatch)
