"""Compare two complete text sections and their exception tables."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'timeout-size'))
from trace import v, inspect, ops, digest

obj = Path('work/i3926-adapt1.o')
sha = lambda x: hashlib.sha256(x).hexdigest()
info = sp.check_output(['readelf', '-sWr', obj], text=True)
print('\n'.join(line.rstrip() for line in info.splitlines()))
adapter, pair, resume = 0x5b2b500, 0x5b0b620, 0x63f0a50
inspect(adapter, [0x4fadcc0, pair, resume])
inspect(pair, [resume])
for pc in (0x4facdd8, 0x4fad00c):
    edge = v.read(pc, 5)
    print(hex(pc), edge.hex())
    assert v.fde(pc)[0] == 0x4facd10 and edge[0] == 232
    assert pc+5+int.from_bytes(edge[1:], 'little', signed=True) == adapter
slots = {0x64e4f98: 0x5a8d7c0, 0x64e4fa0: 0x5a8b3e0, 0x64df4c0: 0x1680cab}
_, off, length = v.sections['.rela.dyn']
found = {}
for addr, kind, dest in struct.iter_unpack('<QQq', v.b[off:off+length]):
    if addr in slots:
        print(hex(addr), kind, hex(dest))
        assert kind == 8 and addr not in found
        found[addr] = dest
assert slots == found
plt = v.read(resume, 6)
assert plt[:2] == b'\xff\x25' and resume+6+struct.unpack('<i', plt[2:])[0] == 0x64ee178
row, = [l for l in sp.check_output(['readelf','-rW','artifacts/node/115/hl-node'],
                                    text=True).splitlines() if l.startswith('00000000064ee178 ')]
print(plt.hex(), row.rstrip())
assert '_Unwind_Resume@' in row and 'JUMP_SLOT' in row

def section(name):
    out = obj.with_suffix('.bin')
    sp.run(['objcopy','-O','binary','-j',name,obj,out], check=True)
    return out.read_bytes()

def exception_table(base, size):
    addr, off, n = v.sections['.eh_frame_hdr']
    entry = v.b.find(struct.pack('<i',base-addr), off+12, off+n)
    assert entry >= off+12 and (entry-off-12)%8 == 0
    fde = addr + struct.unpack_from('<i',v.b,entry+4)[0]
    data = v.read(fde,21)
    assert fde+8+struct.unpack_from('<i',data,8)[0] == base and data[16] == 4
    lsda = fde+17+struct.unpack_from('<i',data,17)[0]
    table = v.read(lsda,size)
    print('FDE',hex(fde),data.hex(),'LSDA',hex(lsda),table.hex())
    return table

records = []
for label, marker, base, size, table_size, fields in [
    ('certificate adapter','adapt',adapter,223,44,[
        (42,'validate',0x4fadcc0),(128,'release_block',0x64e4f98),
        (148,'release_list',0x64e4fa0),(184,'release_list',0x64e4fa0),
        (192,'panic_in_cleanup',0x64df4c0),(205,'drop_in_place',pair),
        (213,'_Unwind_Resume',resume),(219,'panic_in_cleanup',0x64df4c0)]),
    ('owner pair drop','drop_in_place',pair,103,28,[
        (21,'release_block',0x64e4f98),(51,'release_list',0x64e4fa0),
        (85,'release_list',0x64e4fa0),(93,'_Unwind_Resume',resume),
        (99,'panic_in_cleanup',0x64df4c0)])]:
    assert v.fde(base) == (base,base+size)
    sym, = [r.split() for r in info.splitlines() if ' FUNC ' in r and
            (r.endswith(' adapt') if base == adapter else marker in r)]
    assert int(sym[1],16) == 0 and int(sym[2]) == size
    name = sym[-1]
    raw = section('.text.'+name)
    target = v.read(base,size)
    assert len(raw) == size
    table = section('.gcc_except_table.'+name)
    assert len(table) == table_size and table == exception_table(base,table_size)
    rows = info.split("'.rela.text."+name+"'")[1].split('\n\n')[0].splitlines()[2:]
    linked = bytearray(raw)
    relocations = []
    for line,(pos,key,addr) in zip(rows,fields,strict=True):
        row = line.split()
        kind = 'R_X86_64_GOTPCREL' if addr in slots else 'R_X86_64_PLT32'
        assert int(row[0],16) == pos and row[2] == kind and key in row[4]
        assert row[5:] == ['-','4'] and raw[pos:pos+4] == bytes(4)
        struct.pack_into('<i',linked,pos,addr-4-base-pos)
        relocations.append(dict(offset=pos,label=key,address=addr,kind=kind,addend=-4,
                                destination=slots.get(addr,addr)))
    diff = [i for i in range(size) if target[i] != raw[i]]
    print(label,'raw differences',diff,'placed differences',
          [i for i in range(size) if target[i] != linked[i]])
    assert diff and linked == target
    for i in range(size):
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != target
    path = Path('work')/(marker+'.hex')
    path.write_text(raw.hex()+'\n', encoding="utf-8")
    records.append(dict(label=label,start=base,end=base+size,size=size,offset=0,
        dependency='compiler drop glue' if base == pair else None,
        target_sha256=digest,target_body_sha256=sha(target),source=path.name,
        source_sha256=sha(raw),rust_sha256=sha((here/'adapter.rs').read_bytes()),
        raw_equal=size-len(diff),placed_equal=size,lsda_equal=table_size,
        corruptions_rejected=size,relocations=relocations))
print(json.dumps(records))
Path('work/i3926-adapter.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
