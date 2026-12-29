"""Offline x86-64 exchange Location comparison. Run from checkout root."""
import bisect, hashlib, io, json, re, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
import capstone

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(x):
    return hashlib.sha256(x).hexdigest()

def build(d):
    modules = []
    for row in (P/'sites.txt').read_text(encoding="utf-8").splitlines():
        name, *sites = row.split()
        path = f'l1/src/exchange/{name}.rs'
        lines = ['[']
        for line, col in sorted(tuple(map(int, site.split(':'))) for site in sites):
            assert line > len(lines)
            lines += [''] * (line - len(lines) - 1)
            lines.append(' ' * (col-1) + 'core::panic::Location::caller(),')
        (d/path).parent.mkdir(parents=True, exist_ok=True)
        (d/path).write_text('\n'.join(lines+ [']\n']), encoding="utf-8")
        modules.append(f'#[no_mangle] pub static {name}: [Site; {len(sites)}] = include!("{path}");')
    (d/'modules.rs').write_text('\n'.join(modules), encoding="utf-8")
    (d/'probe.rs').write_bytes((P/'probe.rs').read_bytes())
    for cmd in ['rustc +1.95.0 --edition=2021 --crate-type=lib -O --emit=obj probe.rs',
                'ld -shared -Bsymbolic -o probe.so probe.o']:
        subprocess.run(cmd.split(), cwd=d, check=True)
    return tuple((d/f'probe.{ext}').read_bytes() for ext in ('o','so'))

def section(elf, name):
    s = elf.get_section_by_name(name)
    return s['sh_addr'], s.data()

def at(base, data, va, size):
    assert base <= va <= base + len(data) - size
    return data[va-base:va-base+size]

def dynamic(elf):
    entries = struct.iter_unpack('<QQq', section(elf,'.rela.dyn')[1])
    out = {}
    for va, info, add in entries:
        assert va not in out
        out[va] = (info, add)
    return out

def references(elf, slots):
    ranges = [tuple(int(x,16) for x in line.split()[:2]) for line in
              Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    ranges.sort()
    base, text = section(elf,'.text')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = {}
    hits = {}
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', text):
        pc = base+m.start()
        dst = pc+7+struct.unpack_from('<i',text,m.end())[0]
        if dst not in slots:
            continue
        lo,hi = ranges[bisect.bisect_right(ranges,(pc,1<<64))-1]
        if not lo <= pc < hi:
            continue
        if lo not in decoded:
            decoded[lo] = {a for a,n,op,_ in md.disasm_lite(at(base,text,lo,hi-lo),lo)
                           if op == 'lea' and n == 7}
        if pc in decoded[lo]:
            hits.setdefault(dst,[]).append([hex(lo),hex(hi),hex(pc),at(base,text,pc,7).hex()])
    return hits

def run():
    node = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(node) == SHA
    target = ELFFile(io.BytesIO(node))
    assert target['e_machine']=='EM_X86_64'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj, linked = build(Path(tmp))
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        assert (obj,linked) == build(Path(tmp))
    print('node',SHA,'double build identical',digest(obj),digest(linked))
    rust, so = (ELFFile(io.BytesIO(x)) for x in (obj,linked))
    inputs = {}
    for sec in rust.iter_sections():
        if not sec.name.startswith('.rela.data.rel.ro..Lanon'):
            continue
        r, = sec.iter_relocations()
        body = rust.get_section(sec['sh_info']).data()
        symbol = rust.get_section(sec['sh_link']).get_symbol(r['r_info_sym'])
        strings = rust.get_section(symbol['st_shndx'])
        assert strings.name == '.rodata.str1.1' and len(body)==24
        assert (r['r_offset'],r['r_info_type'],symbol['st_value']) == (0,1,0)
        ptr,n,line,col = struct.unpack('<QQII',body)
        off = r['r_addend']
        path = at(0,strings.data(),off,n+1)
        assert ptr==0 and path.endswith(b'\0') and path.startswith(b'l1/src/exchange/')
        inputs[path,body] = (sec['sh_info'],off)
    assert len(inputs)==38
    dr = section(so,'.data.rel.ro')
    names = section(so,'.rodata')
    linked_sites = {}
    for va,(kind,add) in dynamic(so).items():
        if not names[0] <= add < names[0]+len(names[1]):
            continue
        raw = at(*dr,va,24)
        ptr,n = struct.unpack('<QQ',raw[:16])
        assert kind==8 and ptr==add
        path = at(*names,add,n+1)
        linked_sites[path,bytes(8)+raw[8:]] = (va,add)
    assert inputs.keys()==linked_sites.keys()
    ro = section(target,'.rodata')
    data = section(target,'.data.rel.ro')
    dest = {}
    for path,_ in inputs:
        assert ro[1].count(path)==1
        dest[path] = ro[0]+ro[1].index(path)
    rel = dynamic(target)
    slots = {v:a for v,(t,a) in rel.items() if t==8 and ro[0]<=a<ro[0]+len(ro[1])
             and at(*ro,a,16)==b'l1/src/exchange/'}
    assert len(slots)==70 and len(dest)==15
    refs = references(target, slots)
    print('LEAs',sum(map(len,refs.values())),'distinct records',len(refs))
    records, windows, blob = [], [], bytearray()
    packet = P.relative_to(Path.cwd()).as_posix()
    def candidate(va, body, label, basis, record=None):
        offset = len(blob)
        blob.extend(body)
        sha = digest(body)
        row = dict(id=f'node115-exchange-site-{va:x}',target='node115',component='exchange',
                   label=label,section='.rodata' if record is None else '.data.rel.ro',
                   address=va,size=len(body),target_body_sha256=sha,
                   source=dict(path=packet+'/probe.bin',encoding='binary',offset=offset,
                               length=len(body),body_sha256=sha),
                   source_kind='rustc 1.95.0 Location::caller() probe, checked against GNU ld shared object',
                   boundary_basis=basis,evidence=packet+'/records.json')
        if record is not None:
            row['relocations']=dict(path=row['evidence'],pointer=['records',len(records),'relocations'])
            records.append(record)
        windows.append(row)
    for path,va in sorted(dest.items()):
        assert at(*ro,va,len(path))==path and not any(va+i in rel for i in range(len(path)))
        candidate(va,path,path[:-1].decode(),'Complete NUL-terminated .rodata.str1.1 entry addressed by Location, length excludes final NUL')
    adjacent = 0
    used = set()
    for va,add in sorted(slots.items()):
        actual = at(*data,va,24)
        assert not any(va+i in rel for i in range(1,24))
        key, = [k for k in inputs if k[1]==actual and dest[k[0]]==add]
        used.add(key)
        path,body = key
        link_va,link_ptr = linked_sites[key]
        _,n,line,col = struct.unpack('<QQII',body)
        def matches(raw, relocation, pointee):
            return raw==body and relocation==(8,dest[path]) and pointee==path
        pointed = at(*ro,add,n+1)
        assert matches(actual,rel[va],pointed)
        assert not matches(actual,(8,add+1),pointed)
        assert not matches(actual,(1,add),pointed)
        assert not matches(actual,rel[va],pointed[:-1]+b'X')
        assert not matches(actual[:16]+bytes([actual[16]^1])+actual[17:],rel[va],pointed)
        for other in (va-24,va+24):
            if other in slots:
                wrong = at(*data,other,24)
                assert not matches(wrong,rel[other],at(*ro,slots[other],len(path)))
                adjacent += 1
        label = f'{path[:-1].decode()}:{line}:{col} ({va:#x})'
        record = dict(address=hex(va),site=label,object_section=inputs[key][0],
                      string_offset=inputs[key][1],linked=[hex(link_va),hex(link_ptr)],
                      raw=actual.hex(),relocations=[dict(offset=0,width=8,kind=8,addend=add)],
                      lea=refs.get(va,[]))
        candidate(va,body,label,'Entire 24-byte rustc input section with sole ABS64 at +0, linked RELATIVE and full path verified',record)
    assert used==inputs.keys() and adjacent and refs
    print('sites',len(used),'records',len(records),'paths',len(dest),'bytes',len(blob))
    print('rejected adjacent',adjacent,'shifted pointers, wrong kinds, corrupt names and lines',len(records),'each')
    return {'probe.bin':bytes(blob),
            'records.json':(json.dumps(dict(target_sha256=SHA,probe_sha256=digest(blob),records=records),
                                       separators=(',',':')).replace('},{"address"', '},\n{"address"')+'\n').encode(),
            'candidates.json':(json.dumps(dict(schema_version=1,windows=[],data_windows=windows),
                                          separators=(',',':')).replace('},{"id"', '},\n{"id"')+'\n').encode()}

if __name__ == '__main__':
    import sys
    if not __debug__:
        raise RuntimeError('assertions required')
    for name,content in run().items():
        if sys.argv[1:]==['--emit']:
            (P/name).write_bytes(content)
        assert (P/name).read_bytes()==content
        print(name,digest(content))
