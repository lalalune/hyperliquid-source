from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"RE-010-node115-exchange-perp-trade-limits"))
import verify as v

image = v.p.load()
print(v.TARGET, v.bindings(image)["edges"])
for start in [v.ar.MAIN, v.MAIN, 0x4483bb0]:
    _, end = image.exact_fde(start)
    print("fde", hex(start), hex(end), v.digest(v.blob(image,start,end-start)))

def replay(patches=None):
    cpu = v.Replay(image,patches)
    cpu.real = v.REAL | v.ar.REAL | {v.MAIN}
    return cpu

cpu = replay()
cases = [v.Fixture(quantity=n,side=side,present=present)
         for present in (1,0,-1) for side in (0,1)
         for n in (1,196,197,362,363,421)]
cases += [v.Fixture(quantity=25,side=side,privileged=1,aggregate=total)
          for total in (0,v.MAX) for side in (0,1)]
for f in cases:
    print("input", f.line())
    print("target", cpu.probe(f,True))
for pc,i,old,new in [(0x44840f9,0,1,0x29),(0x4484102,0,0x29,1),
                     (0x4480c4f,4,0x29,1),(0x4480292,2,0x29,1)]:
    assert v.blob(image,pc,1)==bytes([old])
    changed = replay({pc:new}).probe(cases[i],True)
    assert changed != cpu.probe(cases[i],True)
    print("mutation",hex(pc),old,new,i,changed)
