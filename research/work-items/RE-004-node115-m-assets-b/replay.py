"""Run from checkout root. All ELF inputs are read as data."""
import bisect
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SITES = {
    'asset/pdi': [(32,14)],
    'perp_meta': [(163,38),(247,72),(287,28)],
    'spot_meta': [(119,33),(125,37),(590,25),(1055,9),(1074,69),(1206,57)],
    'wire_qty': [(29,48)],
    'qtys/impl_sz': [(9,1),(39,1)],
    'qtys/impl_wei': [(6,1)],
    'qtys/impl_ntl': [(n,1) for n in (6,16,26,70,682,683)],
    'qtys/mod': [(n,1) for n in (831,832,833,834,835,847,848)],
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(elf, name):
    s = elf.get_section_by_name(name)
    return s['sh_addr'], s.data()


def dynamic(elf):
    result = {}
    for va, info, add in struct.iter_unpack('<QQq', section(elf,'.rela.dyn')[1]):
        assert va not in result
        result[va] = (info, add)
    return result


def build(tmp):
    # Independent crate per coordinate allows consecutive source lines.
    specs = {}
    for stem, pairs in SITES.items():
        name = 'l1/src/' + stem + '.rs'
        src = tmp / name
        src.parent.mkdir(parents=True, exist_ok=True)
        for line, col in pairs:
            symbol = f'site{len(specs)}'
            lines = (P/'site.rs').read_text(encoding="utf-8").splitlines()
            lines.extend([''] * (line-2-len(lines)))
            lines.extend([f'site!({symbol},', ' '*(col-1)+'std::panic::Location::caller());'])
            src.write_text('\n'.join(lines)+'\n', encoding="utf-8")
            obj = symbol+'.o'
            subprocess.run(['rustc','+1.95.0','--crate-name',symbol,'--crate-type=lib',
                            '-O','--emit=obj',name,'-o',obj],cwd=tmp,check=True)
            elf = ELFFile(io.BytesIO((tmp/obj).read_bytes()))
            parts = [s for s in elf.iter_sections()
                     if s.name.startswith('.data.rel.ro.') and s.data_size == 24]
            loc, = parts
            reloc, = elf.get_section_by_name('.rela'+loc.name).iter_relocations()
            assert (reloc['r_offset'],reloc['r_info_type'],reloc['r_addend']) == (0,1,0)
            sym = elf.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
            path = elf.get_section(sym['st_shndx']).data()
            assert sym['st_value']==0 and path == name.encode()+b'\0'
            specs[symbol] = (loc.data(),path,line,col)
    subprocess.run(['ld','-shared','-o','sites.so',*[s+'.o' for s in specs]],cwd=tmp,check=True)
    linked = ELFFile(io.BytesIO((tmp/'sites.so').read_bytes()))
    rel = dynamic(linked)
    d, data = section(linked,'.data.rel.ro')
    r, names = section(linked,'.rodata')
    models = {}
    for symbol,(raw,path,line,col) in specs.items():
        sym, = linked.get_section_by_name('.dynsym').get_symbol_by_name(symbol)
        slot = sym['st_value']
        kind, loc = rel[slot]
        typ, ptr = rel[loc]
        assert kind == typ == 8 and d <= loc <= d+len(data)-24
        assert struct.unpack_from('<Q',data,slot-d)[0] == loc
        assert data[loc-d:loc-d+24] == struct.pack('<Q',ptr)+raw[8:]
        assert names[ptr-r:ptr-r+len(path)] == path and ptr >= r
        assert struct.unpack('<QQII',raw) == (0,len(path)-1,line,col)
        models[path,line,col] = (raw,loc,ptr)
    assert len(rel)==2*len(models)
    return models


def references(elf, addresses):
    bounds = {}
    with open('work/index/node-115-fde.tsv') as f:
        next(f)
        for row in f:
            a,b,_,sec,*_ = row.split('\t')
            if sec=='.text':
                bounds[int(a,16)] = int(b,16)
    starts = sorted(bounds)
    base,code = section(elf,'.text')
    md = Cs(CS_ARCH_X86,CS_MODE_64)
    refs = {}
    # Candidate RIP LEAs must also decode at the same instruction boundary
    # in a forward sweep from the indexed FDE start.
    for m in re.finditer(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])',code):
        va = base+m.start()
        dst = va+7+struct.unpack_from('<i',code,m.start()+3)[0]
        if dst not in addresses or dst in refs:
            continue
        a = starts[bisect.bisect_right(starts,va)-1]
        if va+7>bounds[a]:
            continue
        for pc,n,op,args in md.disasm_lite(code[a-base:va+7-base],a):
            if pc==va and n==7 and op=='lea':
                refs[dst] = [hex(a),hex(bounds[a]),hex(pc),code[pc-base:pc-base+n].hex()]
    return refs


assert __debug__
target = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(target)==SHA
elf = ELFFile(io.BytesIO(target))
r, ro = section(elf,'.rodata')
d, data = section(elf,'.data.rel.ro')
rel = dynamic(elf)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    models = build(Path(tmp))
paths = {}
for path,_,_ in models:
    assert ro.count(path)==1
    paths[r+ro.index(path)] = path
sites = sorted(a for a,(k,b) in rel.items() if b in paths and d<=a<d+len(data))
refs = references(elf,set(sites))
assert len(refs)==len(sites)==144
out = bytearray()
rows = []
records = []
offsets = {}


def candidate(a, body, label, basis, record):
    index = len(records)
    if body not in offsets:
        offsets[body] = len(out)
        out.extend(body)
    raw = data[a-d:a-d+len(body)] if a>=d else ro[a-r:a-r+len(body)]
    assert body==raw
    record.update(address=hex(a),raw=raw.hex(),source_offset=offsets[body])
    records.append(record)
    evidence = str(P/'records.json')
    rows.append(dict(id=f'node115-assets-site-{a:x}',target='node115',component='assets',
        label=label,section='.data.rel.ro' if a>=d else '.rodata',address=a,size=len(body),
        target_body_sha256=digest(raw),source=dict(path=str(P/'probe.bin'),encoding='binary',
        offset=offsets[body],length=len(body),body_sha256=digest(body)),
        source_kind='rustc 1.95.0 Location::caller() probe before GNU ld placement',
        boundary_basis=basis,evidence=evidence,relocations=dict(path=evidence,
        pointer=['records',index,'relocations']) if a>=d else None))


for a,path in sorted(paths.items()):
    candidate(a,path,path[:-1].decode(),'Complete NUL-terminated Rust filename input section, referenced by RELATIVE addends',{})


def matches(raw, relocation, path, expected):
    kind, ptr = relocation
    return (raw==expected and kind==8 and r<=ptr<=r+len(ro)-len(path)
            and ro[ptr-r:ptr-r+len(path)]==path)


used = set()
adjacent = []
same_body = []
for a in sites:
    raw = data[a-d:a-d+24]
    kind, ptr = rel[a]
    path = paths[ptr]
    _,length,line,col = struct.unpack('<QQII',raw)
    key = path,line,col
    expected, linked_loc, linked_path = models[key]
    used.add(key)
    assert matches(raw,rel[a],path,expected)
    assert [i for i in range(-7,24) if a+i in rel]==[0]
    assert not matches(raw,(kind,ptr+1),path,expected)
    assert not matches(raw,(1,ptr),path,expected)
    assert not matches(raw[:16]+bytes([raw[16]^1])+raw[17:],rel[a],path,expected)
    for wrong,name in paths.items():
        if wrong!=ptr and len(name)==length+1:
            assert not matches(raw,(kind,wrong),path,expected)
            if (name,line,col) in models and models[name,line,col][0]==raw:
                same_body.append([hex(a),hex(ptr),hex(wrong)])
    if a+24 in refs:
        neighbor = data[a+24-d:a+48-d]
        assert not matches(neighbor,rel[a+24],path,expected)
        adjacent.append([hex(a),hex(a+24)])
    candidate(a,expected,f'Location {path[:-1].decode()}:{line}:{col} ({a:#x})',
              'Complete 24-byte rustc input section, one RELATIVE filename pointer and FDE-contained RIP LEA',
              dict(linked_location=hex(linked_loc),linked_path=hex(linked_path),
                   xref=refs[a],relocations=[dict(offset=0,width=8,kind=kind,addend=ptr)]))
assert used==set(models) and same_body and adjacent
controls = dict(adjacent=adjacent,identical_body_wrong_filename=same_body)
files = {'records.json':dict(target_sha256=SHA,records=records,controls=controls),
         'candidates.json':dict(schema_version=1,windows=[],data_windows=rows)}
products = {name:(json.dumps(value,separators=(',',':'))+'\n').encode() for name,value in files.items()}
products['probe.bin'] = bytes(out)
print('target',SHA)
print('rustc objects',len(models),'linked RELATIVE pairs',len(models),'unique file strings',len(paths))
print('target Location raw + pointed filename + RELATIVE + LEA',len(refs),'of',len(sites))
print('PDI',hex(0x64443f0),refs[0x64443f0],hex(rel[0x64443f0][1]))
print('reject shifted pointer, wrong kind and line mutation per site',len(sites))
print('reject adjacent',len(adjacent),adjacent[0],'same raw wrong name',len(same_body),same_body[0])
print('candidate objects',len(rows),'bytes',sum(w['size'] for w in rows),'probe',digest(out))
if sys.argv[1:]==['--emit']:
    for name,blob in products.items():
        (P/name).write_bytes(blob)
else:
    assert len(sys.argv)==1
    for name,blob in products.items():
        assert (P/name).read_bytes()==blob,name
    print('all packet products reproduced')
