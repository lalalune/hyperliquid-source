"""Offline comparison of the independent Rust time arithmetic."""
from pathlib import Path
import runpy
import tempfile

api = runpy.run_path(str(Path(__file__).parents[1]/'ledger-time/replay.py'))
trace, ins, rel, rip, read, run, digest = (api[k] for k in
    ('trace','ins','rel','rip','read','run','digest'))
start = 0x162a9a0
trace(0x51ca4e0, (0x51ca616, 0x51ca62e))
assert rel[rip(ins[0x51ca623])] == start
trace(start)
target = read(start, 354)
assert api['image'].exact_fde(start) == (start, start+len(target))
slots = {'add':0x64df520, 'sub':0x64df848}
for op, slot in slots.items():
    addr = rel[slot]
    trace(addr)
    msg = read(rip(ins[addr+7]), ins[addr+14].operands[1].imm >> 1)
    print(hex(slot),hex(addr),msg)
    assert (b'add' if op=='add' else b'subtract') in msg

def build(w):
    run('rustc','--edition=2024','--crate-type=lib','-O','-C','overflow-checks=yes',
        '--emit=obj','time.rs',cwd=w)
    obj = w/'time.o'
    [symbol] = [s.split()[-1] for s in run('nm','-S',obj).splitlines() if '5shift' in s]
    section = '.text.'+symbol
    run('objcopy','--dump-section',section+'=raw','time.o',cwd=w)
    raw = (w/'raw').read_bytes()
    print(len(raw),digest(raw),raw.hex())
    assert len(raw)==len(target)
    records = run('objdump','-r','-j',section,obj).splitlines()
    placed = bytearray(raw)
    fields = set()
    locations = iter([0x6405848,0x6405860,0x64058a8,0x6405890,0x6405878,0x6405830])
    for line in records:
        if 'R_X86_64_' not in line:
            continue
        offset,kind,sym = line.split()
        off = int(offset,16)
        assert sym.endswith('-0x0000000000000004')
        if kind=='R_X86_64_PC32':
            assert sym.startswith('.data.rel.ro.')
            dest = next(locations)
        else:
            assert kind=='R_X86_64_GOTPCREL'
            [dest] = [v for k,v in slots.items() if 'panic_const_'+k+'_overflow' in sym]
        print(line,hex(dest))
        placed[off:off+4] = (dest-4-start-off).to_bytes(4,'little',signed=True)
        fields.update(range(off,off+4))
    assert len(fields)==48 and placed==target
    print('raw',sum(x==y for x,y in zip(raw,target)), 'outside fields',len(raw)-len(fields),
          'placed',len(placed),digest(placed))
    placed[0x11d] ^= 8
    assert placed!=target
    placed[0x11d] ^= 8
    placed[0x29] ^= 1
    assert placed!=target
    print('slot and comparison corruption rejected')
    return raw

with tempfile.TemporaryDirectory() as tmp:
    w=Path(tmp)
    (w/'time.rs').write_bytes((api['source']/'time.rs').read_bytes())
    assert build(w)==build(w)
