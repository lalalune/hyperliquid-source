"""Rebuild names from the target descriptors and ordinal and digit tables."""
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).parent
a = runpy.run_path(str(here.parent/'writer-rotation/replay.py'))
ins, body, rel, rip, image, run, digest = (a[k] for k in
    ('ins','body','rel','rip','image','run','digest'))
read = a['api']['read']
for site, target in [(0x15465e4,0x150ce90),(0x154668d,0x150ce90),
                     (0x15465fa,0x150cf50),(0x154661a,0x141e3a0),
                     (0x15466aa,0x141e3a0),(0x4e3c663,0x14c3b30)]:
    slot = rip(ins[site])
    assert rel[slot] == target
    print(hex(site),hex(slot),hex(target))
for start in [0x150ce90,0x150cf50,0x15ebba0]:
    ins.update(body(*image.exact_fde(start),[(0,2**32)]))
assert rip(ins[0x15465ce]) == rip(ins[0x1546677]) == 0x15ebba0
assert rel[rip(ins[0x15ebbad])] == 0x167fa70
assert rel[rip(ins[0x150cfd3])] == 0x167e9d0

def data(site, length):
    va = rip(ins[site])
    raw = read(va,length)
    print(hex(va),raw.hex())
    return raw

daily = data(0x1546699,5)
hourly = data(0x1546606,15)
fmt = data(0x150ceb2,6)
digits = data(0x150cf78,200)
assert fmt == b'%Y%m%d'
assert daily == b'\xc0\x01/\xc0\0'
assert hourly == b'\xc0\x08/hourly/\xc0\x01/\xc0\0'
assert rip(ins[0x150cfa0]) == rip(ins[0x150cf78])
table = read(0x46bfcb,733)
print('date corrections',digest(table))

def names(desc, offsets):
    result = []
    for year, short in [(2023,1),(2024,0)]:
        for ordinal in range(1,367-short):
            i = 2*ordinal+short
            md = i+offsets[i]
            date = f'{year:04}{md>>6:02}{(md>>1)&31:02}'.encode()
            for h in range(26):
                hour = digits[2*h+(h<10):2*h+2]
                args = iter([b'a/',date,hour])
                code = iter(daily if h==25 else desc)
                name = bytearray()
                for op in code:
                    if op == 0:
                        break
                    if op == 192:
                        name.extend(next(args))
                    else:
                        name.extend(next(code) for _ in range(op))
                result.append(bytes(name))
    return result

expected = names(hourly,table)
for mismatch in (names(hourly.replace(b'hourly',b'Hourly'),table),
                 names(hourly,table[:120]+bytes([table[120]^2])+table[121:])):
    n = sum(x!=y for x,y in zip(expected,mismatch,strict=True))
    assert n
    print('corrupted data differences',n)
with tempfile.TemporaryDirectory() as d:
    lib = Path(d)/'libnode115_claim_rewards.rlib'
    exe = Path(d)/'probe'
    for opt in ['-Copt-level=0','-O']:
        args = ['rustc','--edition=2024',opt]
        run(*args,'--crate-name=node115_claim_rewards','--crate-type=lib',
            'src/node115-claim-rewards/lib.rs','-o',lib)
        run(*args,here/'probe.rs','--extern',f'node115_claim_rewards={lib}','-o',exe)
        actual = run(exe).encode()
        assert actual.splitlines()==expected
        print(opt,len(expected),'submitted names matched',digest(actual))
