"""Static #115 branch transcription versus the independent assets crate."""
import sys, subprocess as sp, tempfile, struct
from pathlib import Path
from collections import Counter
q = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(q.parent / 'perp-wire-grid'))
from check import trace, elf, assets, capstone

print('capstone', capstone.__version__)
body = elf.read(0x25da0b0, 330)
digest = '83c696a55bb2b8442ef01f4d70b4ab47ff2ef6687bf998d00c16b97237eb2ed1'
assert elf.sha(body) == digest
trace(0x25da0b0, 0x25da1fa, [])
assert elf.ends[0x28946b0] == 0x2894f94
assert elf.read(0x28949db, 5).hex() == 'e8d056d4ff'
for site in (0x25da1e0, 0x25da1ed):
    loc = site+7+int.from_bytes(elf.read(site+3,4),'little',signed=True)
    slot = site+13+int.from_bytes(elf.read(site+9,4),'little',signed=True)
    n,line,col = struct.unpack('<QII', elf.read(loc+8,16))
    print(hex(site),hex(loc),elf.read(elf.rel[loc],n),line,col,hex(slot),hex(elf.rel[slot]))
for i in range(len(body)):
    changed = bytearray(body)
    changed[i] ^= 1
    assert elf.sha(changed) != digest
print('single-bit body negatives',len(body))

def reference(asset,d,b,mutation=''):
    if b[9] == 2 and mutation != 'no bypass':
        return f'1a2 {b[0]} 2'
    pdi = (asset*0x346dc5d63886594b)>>75
    if pdi != 1 or asset-10000*pdi >= 2:
        return 'lookup'
    if d >= 7:
        return 'precision'
    # 0x25da120..176. Bits of the exponent select immediate factors.
    e = d+2
    step = (e & 1)*9+1
    if e & 2: step *= 100
    if e & 4: step *= 10000
    if d == 6: step *= 100000000
    raw = int.from_bytes(b[:8],'little')
    if mutation == 'truncate': raw &= 0xffffffff
    a,r = divmod(raw,step)
    if (step > raw and mutation != 'zero') or (r and mutation != 'floor'):
        return '69'
    return f"1a2 {a} {b[8]} {b[9] if mutation != 'lose kind' else 0}"

cases = []
for d,step in enumerate([100,1000,10000,100000,1000000,10000000,100000000]):
    for n in (0,1,255,256,2**32//step,2**32//step+1,2**32,(2**64-1)//step):
        for raw in {max(0,n*step-1),n*step,min(n*step+1,2**64-1),2**32-1,2**32,2**64-1}:
            for kind in (0,1,2,255):
                for flag in (0,1,2,255):
                    cases.append((10001,d,struct.pack('<QBB',raw,flag,kind)))
for asset in (0,9999,10000,10002,20000,2**64-1):
    for d in (0,7,255):
        for s in range(256):
            cases.append((asset,d,bytes([s])+bytes([255])*8+bytes([2])))
            cases.append((asset,d,struct.pack('<QBB',100,1,s)))
cases = sorted(set(cases))
data = ''.join(f'{a} {d} {b.hex()}\n' for a,d,b in cases).encode()
want = [reference(*c) for c in cases]
print(len(cases),elf.sha(data),Counter(w.split()[0] for w in want))
for mutation in ('no bypass','truncate','zero','floor','lose kind'):
    count = sum(reference(*c,mutation)!=w for c,w in zip(cases,want,strict=True))
    assert count
    print(mutation,count)
for name in ('src/perp_grid.rs','src/meta.rs','src/pdi.rs','Cargo.lock'):
    print(name,elf.sha((assets/name).read_bytes()))
with tempfile.TemporaryDirectory(dir='work') as t:
    for mode in ('debug','release'):
        lib = Path(t)/mode
        opts = ['--offline','--locked','--manifest-path',assets/'Cargo.toml','--target-dir',t]
        if mode=='release': opts.append('--release')
        for op in ('build','test'):
            log = sp.check_output(['cargo',op,'--quiet',*opts],text=True)
            for line in log.splitlines():
                if line.startswith('test result'): print(mode,line.split('; finished')[0])
        sp.run(['rustc','-O','--edition=2024','--extern',f'node115_assets={lib}/libnode115_assets.rlib',
                '-L',f'dependency={lib}/deps',q/'run.rs','-o',Path(t)/'run'],check=True)
        out = sp.check_output([Path(t)/'run'],input=data)
        for i,(got,w) in enumerate(zip(out.decode().splitlines(),want,strict=True)):
            assert got == w,(cases[i],got,w)
        print(mode,len(want),'matched',elf.sha(out))
