"""Offline comparison with the immediate writer's two rotation FDEs."""
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
api = runpy.run_path(str(here.parent/'immediate-writer/replay.py'))
body, image, rip, run, digest = (api[k] for k in ('body','image','rip','run','digest'))
rel = image.relative()
ins = api['writer']
for call, dest in [(0x4e3c5e0,0x1546570),(0x154659a,0x1567ad0)]:
    slot = rip(ins[call])
    assert rel[slot] == dest
    print(hex(call),hex(slot),hex(dest))
    ins.update(body(*image.exact_fde(dest),[(0,2**32)]))

def imm(at):
    return ins[at].operands[-1].imm

assert [imm(a) for a in (0x1546589,0x15465a3,0x15465ac,0x154664a)] == [
    0x1546643,0x15465b2,0x154664c,0x154665f]
limit, factor, shift, reject = map(imm,[0x1567ad8,0x1567ae2,0x1567aeb,0x1567af3])
assert (limit,factor,shift,reject)==(921600,0x91a2b3c5,43,90000)

def model(scale, hourly):
    out = bytearray()
    for mode in (0,1,2):
        for day in (7,8):
            for s in (*range(90001),921599,921600,4294967295):
                h = s*scale >> shift
                if mode != hourly:
                    result = int(day != 7)
                elif s >= limit or s >= reject:
                    result = 255
                elif h != 12 or day != 7:
                    result = h+2
                else:
                    result = 0
                out.append(result)
    return out

expected = model(factor, imm(0x1546582))
for bad in [model(factor ^ 65536,1),model(factor,0)]:
    n = sum(a!=b for a,b in zip(expected,bad,strict=True))
    assert n
    print('mutant differences',n)
with tempfile.TemporaryDirectory() as d:
    src = Path('src/node115-claim-rewards')
    lib = Path(d)/'libnode115_claim_rewards.rlib'
    exe = Path(d)/'test'
    for opt in ['-Copt-level=0','-O']:
        args = ['rustc','--edition=2024',opt]
        run(*args,'--crate-name=node115_claim_rewards','--crate-type=lib',src/'lib.rs','-o',lib)
        run(*args,here/'probe.rs','--extern',f'node115_claim_rewards={lib}','-o',exe)
        actual = subprocess.check_output([exe])
        assert actual == expected
        print(opt,len(actual),'matched',digest(actual))
