from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

image = v.p.load()
print(v.TARGET, v.bindings(image)["edges"])
for start in [v.MAIN, 0x4483920]:
    _, end = image.exact_fde(start)
    print("fde", hex(start), hex(end), v.digest(v.blob(image,start,end-start)))
cases = list(v.cases())[:14]
for side in (0,1):
    for present in (0,1):
        for aggregate in (0,300000,v.MAX):
            for n in (25,26):
                cases.append(v.Fixture(side=side, present=present, aggregate=aggregate,
                                       quantity=n, pos=65 if side else -50))
cpu = v.Replay(image)
for f in cases:
    print("input", f.line())
    print("target", cpu.probe(f))
for pc,i,old,new in [(0x4480292,0,0x29,1),(0x4480c04,6,0x76,0x72),
                     (0x4480c4f,0,0x29,1),(0x4483a8c,0,1,0x31),(0x4483b41,0,0x29,1)]:
    assert v.blob(image,pc,1)==bytes([old])
    changed = v.Replay(image,{pc:new}).probe(cases[i])
    assert changed != cpu.probe(cases[i])
    print("mutation",hex(pc),old,new,i,changed)
