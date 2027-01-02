"""ABCI leaf dispatch comparisons. Run at repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 'a9c19473ef9576689483f4613553c7abb11752a4'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def matches(src, body):
    if len(src) != len(body):
        return False
    if len(src) == 12:
        return src == body
    return (len(src) == 35 and src[:24] == body[:24] and src[28:] == body[28:]
            and src[23] == 0xe8)


def compare():
    import capstone
    from elftools.elf.elffile import ELFFile
    from ownership import Image, TARGET, load_fdes, RIP
    image = Image(TARGET.read_bytes())
    fdes = dict(load_fdes(image.data))
    def code(a):
        off = image.offset(a)
        return image.data[off:off+fdes[a]-a]
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = Path(tmp) / 'visitors.o'
        flags = ['rustc', '+1.95.0', '--crate-type', 'lib', '-C', 'opt-level=3',
                 '-C', 'overflow-checks=yes', '--emit=obj', '-o', str(obj), str(HERE / 'visitors.rs')]
        subprocess.run(flags, check=True)
        first = obj.read_bytes()
        subprocess.run(flags, check=True)
        if not (first == obj.read_bytes()):
            raise AssertionError()
    elf = ELFFile(io.BytesIO(first))
    symbols = elf.get_section_by_name('.symtab')
    syms = {n: symbols.get_symbol_by_name(n)[0] for n in ('empty', 'name')}
    src = {n: elf.get_section(s['st_shndx']).data() for n, s in syms.items()}
    if not (all(s['st_value'] == 0 and s['st_size'] == len(src[n]) for n,s in syms.items())):
        raise AssertionError()
    if not (not elf.get_section_by_name('.rela.text.empty')):
        raise AssertionError()
    r, = elf.get_section_by_name('.rela.text.name').iter_relocations()
    if not ((r['r_offset'], r['r_info_type'], r['r_addend']) == (24, 4, -4)):
        raise AssertionError()
    section = elf.get_section(symbols.get_symbol(r['r_info_sym'])['st_shndx'])
    if not ('append' in section.name):
        raise AssertionError()
    reloc = dict(offset=24, type=4, size=4, addend=-4)
    if not (len(src['empty']) == 12 and len(src['name']) == 35):
        raise AssertionError()
    targets = {a:n for n,s in src.items() for a,b in fdes.items()
               if b-a == len(s) and matches(s,code(a))}
    if not (len(targets) == 19 and 0x41d6980 in targets and 0x4507070 in targets):
        raise AssertionError()
    descriptors = {}
    for slot,a in image.relative.items():
        if a in targets:
            size, align = struct.unpack_from('<QQ', image.data, image.offset(slot)-16)
            if not ((size,align) in ([(0,1)] if targets[a]=='empty' else [(24,8),(32,8)])):
                raise AssertionError()
            create = image.relative[slot+8]
            if not (create in fdes and image.within(slot,'.data.rel.ro')):
                raise AssertionError()
            descriptors[slot-24] = [a,size,align,create]
    shard = 'research/byte-windows/fp-abci.json'
    callers = json.loads(subprocess.check_output(['git','show',BASE+':'+shard]))['windows']
    witnesses = {a:[] for a in targets}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for w in sorted(callers, key=lambda w:w['start']):
        a = w['start']
        if w.get('dependency') or fdes.get(a)!=w['end']:
            continue
        for pc,size,op,args in decoder.disasm_lite(code(a),a):
            if op=='call' and args.startswith('0x') and int(args,16) in targets:
                witnesses[int(args,16)].append([hex(a),hex(pc),'call'])
            if op=='lea' and (m:=RIP.search(args)):
                dest = pc+size+int(m[2],0)*(1 if m[1]=='+' else -1)
                if dest in descriptors:
                    witnesses[descriptors[dest][0]].append([hex(a),hex(pc),hex(dest)])
    from fde_extents import eh_frame_records
    unwind = {r['start']: r for r in eh_frame_records(image.data)[1] if r['start'] in targets}
    frame = elf.get_section_by_name('.eh_frame').data()
    by_symbol = {symbols.get_symbol(r['r_info_sym'])['st_shndx']:r['r_offset']-8
                 for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    def record(data, off):
        return data[off:off+4+struct.unpack_from('<I',data,off)[0]]
    rows = []
    for a,n in sorted(targets.items()):
        s, body = src[n], code(a)
        if not (witnesses[a]):
            raise AssertionError(hex(a))
        if n=='name':
            def destination(buf):
                return a+28+struct.unpack_from('<i',buf,24)[0]
            if not (destination(body) == 0x141a8c0):
                raise AssertionError()
            wrong = bytearray(body)
            wrong[24] ^= 1
            if not (matches(s,wrong) and destination(wrong)!=0x141a8c0):
                raise AssertionError()
        u = unwind[a]
        obj_fde = record(frame,by_symbol[syms[n]['st_shndx']])
        target_fde = record(image.data,image.offset(u['fde']))
        if not (record(image.data,image.offset(u['cie'])) == record(frame,0)):
            raise AssertionError()
        if not (u['lsda'] is None and obj_fde[:4]+obj_fde[12:] == target_fde[:4]+target_fde[12:]):
            raise AssertionError()
        if not (not matches(s,body[:-1]) and not matches(s,bytes([body[0]^1])+body[1:])):
            raise AssertionError()
        rows.append(dict(start=a,end=fdes[a],symbol=n,source_offset=0 if n=='empty' else 12,
                         source_body_sha256=digest(s),target_body_sha256=digest(body),
                         fde=hex(u["fde"]),fde_hex=target_fde.hex(),target_hex=body.hex(),relocations=[reloc] if n=='name' else [],
                         raw_diff=[i for i,(x,y) in enumerate(zip(s,body)) if x!=y],
                         callers=witnesses[a],descriptors=[[hex(k),v[1],v[2],hex(v[3])]
                         for k,v in sorted(descriptors.items()) if v[0]==a]))
    print('19 FDEs',len(descriptors),'descriptors',sum(map(len,witnesses.values())),'caller sites',
          sum(len(code(a)) for a in targets)-sum(len(r['raw_diff']) for r in rows),'raw-equal bytes')
    return src['empty']+src['name'],dict(sha256=SHA,source_revision=BASE,records=rows)


if __name__=='__main__':
    sys.path[:0] = ['tools',str(HERE.parent/'RE-001-node115-fde-component-ownership')]
    bodies, census = compare()
    for path, data in [(HERE/'bodies.bin',bodies),(HERE/'census.json',(json.dumps(census,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            path.write_bytes(data)
        else:
            if not (path.read_bytes()==data):
                raise AssertionError()
