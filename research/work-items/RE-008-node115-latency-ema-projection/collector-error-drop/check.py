"""Replay from the repository root. Never execute the target."""
from pathlib import Path
import runpy
import struct
import tempfile

assert __debug__
p = Path(__file__).parent
lib = runpy.run_path(str(p.parent / 'collector-last-row/check.py'))
node, run, digest = (lib[k] for k in ('NODE', 'run', 'digest'))
start, helper = 0x50efea0, 0x50f0580
target = lib['target'](start, start+14, [])
slots = set()
for line in run('readelf', '-rW', node).splitlines():
    row = line.split()
    if len(row)==4 and row[2]=='R_X86_64_RELATIVE' and int(row[3],16)==start:
        print(line)
        slots.add(int(row[0],16))
assert {0x649ff88, 0x649ffd0} <= slots
# Recheck the complete registered callee separately from the new caller.
blob = Path('research/work-items/RE-002-node115-wave20-alloc-drop-link/linked-code.bin')
linked = blob.read_bytes()[186453:186453+206]
assert digest(linked)=='9954d9588fa29f8ed9d3c745a3fca27d041b96e21dedcd56034310bc7886b795'
assert linked==node.read_bytes()[helper-4096:helper-4096+206]
print('registered io::Error',hex(helper),len(linked),digest(linked))


def build(test):
    with tempfile.TemporaryDirectory() as tmp:
        obj, out = Path(tmp)/'probe.o', Path(tmp)/'out'
        cmd = ['rustc','-O','--edition=2021',p/'probe.rs']
        run(*cmd,'--crate-type=lib','--emit=obj','-o',obj)
        sections = {}
        for record in run('objdump','-r',obj).split('RELOCATION RECORDS FOR [')[1:]:
            name, rows = record.split(']:',1)
            sections[name] = [r.split() for r in rows.strip().splitlines()[1:] if r.strip()]
        slot, = [rows[0] for name, rows in sections.items()
                 if name.startswith('.data.rel.ro.') and 'drop_in_place$LT$probe..Adapter' in rows[0][2]]
        assert int(slot[0],16)==0 and slot[1]=='R_X86_64_64'
        field, = sections[slot[2]]
        off, kind, symbol = field
        assert int(off,16)==9 and kind=='R_X86_64_PLT32'
        assert 'drop_in_place$LT$std..io..error..Error$GT$' in symbol
        assert symbol.endswith('-0x0000000000000004')
        def extract(name):
            run('objcopy','-O','binary','-j',name,obj,out)
            return out.read_bytes()
        raw = extract(slot[2])
        local = extract(symbol.split('-')[0])
        if test:
            run(*cmd,'--test','-o',out)
            print(run(out).split('finished in')[0].strip())
        return slot, field, raw, local


result = build(True)
assert result==build(False)
slot, field, raw, local = result
print('vtable',*slot)
print('branch',*field)
print('local helper extent mismatch',len(local),len(linked),digest(local))
assert len(local)==172
print('raw',raw.hex(),digest(raw))
assert raw[9:13]==bytes(4)


def place(dest, raw=raw):
    if raw[9:13]!=bytes(4):
        return None
    return raw[:9]+struct.pack('<i',dest-start-9-4)+raw[13:]


placed = place(helper)
assert placed==target
print('placed',placed.hex(),'raw equal',sum(a==b for a,b in zip(raw,target)),'of',len(target))
assert place(helper+1)!=target and place(start)!=target
for i in range(len(target)):
    bad = bytearray(raw)
    bad[i]^=1
    assert place(helper,bad)!=target
print('rejected two wrong destinations and 14 changed input bytes including nonzero placeholders')
