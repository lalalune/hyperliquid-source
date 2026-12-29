# SPDX-License-Identifier: MIT
import csv, json, hashlib, subprocess, tempfile, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE start, exclusive end, first descriptor, ordered pointer destinations.
GROUPS = [
    (0x2ed8c30, 0x2ed8e75, 0x6460f28, 0x641e18, [0x641e29, 0x641e2f, 0x641db6]),
    (0x2ee20a0, 0x2ee21bc, 0x64612a0, 0x642359, [0x642367]),
    (0x2ee27b0, 0x2ee2b1f, 0x64612c8, 0x459c10,
     [0x6423a9, 0x459fa4, 0x6423b0, 0x6423b5, 0x6423ba]),
]

def digest(b):
    return hashlib.sha256(b).hexdigest()

def read(e, section, va, size):
    s = e.get_section_by_name(section)
    off = va - s['sh_addr']
    assert 0 <= off <= s['sh_size'] - size
    e.stream.seek(s['sh_offset'] + off)
    return e.stream.read(size)

def dynamic(e, low, high):
    data = e.get_section_by_name('.rela.dyn').data()
    return {a: (kind, dest) for a, kind, dest in struct.iter_unpack('<QQq', data)
            if low <= a < high}

def xrefs(node):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    result = {}
    with open("work/index/node-115-fde.tsv") as f:
        bounds = {int(r['start_va'],16): int(r['end_va'],16)
                  for r in csv.DictReader(f, delimiter='\t')}
    for lo, hi, base, _, names in GROUPS:
        assert bounds[lo] == hi
        expected = set(range(base, base+40*len(names), 40))
        ins = list(md.disasm(read(node, '.text', lo, hi-lo), lo))
        assert sum(i.size for i in ins) == hi-lo
        for i in ins:
            if i.mnemonic == 'lea' and i.op_str.startswith('rcx, ') and i.operands[1].mem.base == X86_REG_RIP:
                dest = i.address + i.size + i.disp
                if dest in expected:
                    result[dest] = (hex(lo), hex(i.address), i.bytes.hex())
        assert expected <= result.keys()
    return result

def built_records(obj, linked, linkmap):
    sections = list(obj.iter_sections())
    lines = linkmap.read_text(encoding="utf-8").splitlines()
    dyn = dynamic(linked, 0, 2**64)
    records = {}
    for idx, s in enumerate(sections):
        if not s.name.startswith('.data.rel.ro.') or s['sh_size'] != 40:
            continue
        rela, = [r for r in sections if r['sh_type']=='SHT_RELA' and r['sh_info']==idx]
        assert [(r['r_offset'], r['r_info_type']) for r in rela.iter_relocations()] == [(0,1),(16,1)]
        line, = [i for i,l in enumerate(lines) if l.strip()==s.name]
        addr, size = [int(x,16) for x in lines[line+1].split()[:2]]
        assert size == 40
        b = bytearray(read(linked, '.data.rel.ro', addr, size))
        values = []
        for off in (0,16):
            kind, ptr = dyn[addr+off]
            assert kind == 8
            length = struct.unpack_from('<Q', b, off+8)[0]
            values.append(read(linked, '.rodata', ptr, length))
            b[off:off+8] = bytes(8)
        assert b == s.data()
        index = struct.unpack_from('<I', b, 32)[0]
        key = (values[0].decode(), index)
        assert key not in records
        records[key] = (addr, bytes(b), values)
    assert len(records)==9
    return records

def compare(node, records):
    refs = xrefs(node)
    dyn = dynamic(node, 0x6460f00, 0x6461390)
    raw, rows, log = bytearray(), [], {}
    strings = {}
    def add(va, data, label, section, rel=None):
        assert read(node, section, va, len(data)) == data
        rows.append(dict(id=f'node115-info-tag-{va:x}', label=label,
            target='node115', component='info-api', section=section,
            address=va, size=len(data), target_body_sha256=digest(data),
            source=dict(path=str(P/'source.bin'), encoding='binary', offset=len(raw),
                        length=len(data), body_sha256=digest(data)),
            source_kind='Rust 1.95.0 Serde derive linked data',
            boundary_basis='Complete compiler section with two RELA slots' if rel else 'Exact Rust str extent from linked descriptor',
            evidence=str(P/'records.json'), relocations=rel))
        raw.extend(data)

    for group, (_, _, base, enum_ptr, variants) in zip(
            ['VaultRelationship','FAssetPosition','UserRole'], GROUPS, strict=True):
        for i, variant_ptr in enumerate(variants):
            va = base + 40*i
            addr, data, values = records[group,i]
            label = group+'::'+values[1].decode()
            slots = {0:(8,enum_ptr), 16:(8,variant_ptr)}
            actual = {a-va:r for a,r in dyn.items() if va<=a<va+40}
            def match(body, pointers):
                return (body == data and pointers == slots and
                    all(read(node,'.rodata',pointers[o][1],len(v)) == v
                        for o,v in zip((0,16),values)))
            body = read(node,'.data.rel.ro',va,40)
            assert match(body, actual), (label, body.hex(),data.hex(),actual,slots,values)
            if group == "FAssetPosition":
                short = bytearray(data)
                struct.pack_into("<Q",short,8,len(b"AssetPosition"))
                assert not match(short,actual) and values[0][1:]==b"AssetPosition"
            adjacent = va+40 if i+1<len(variants) or len(variants)==1 else va-40
            print(hex(va),label,body.hex(),hex(enum_ptr),hex(variant_ptr),hex(adjacent))
            neighbor = read(node,'.data.rel.ro',adjacent,40)
            bad = bytearray(body)
            bad[32] ^= 1
            assert not match(neighbor, actual)
            assert not match(bad, actual)
            assert not match(body, {**actual, 16:dyn[adjacent+16]})
            assert not match(body, {**actual, 0:(8,enum_ptr+1)})
            assert not match(body, {**actual, 16:(1,variant_ptr)})
            assert not match(body, {0:actual[0]})
            for dest, value in zip((enum_ptr,variant_ptr),values):
                assert strings.setdefault(dest,value)==value
            log[hex(va)] = dict(tag=label, source_va=hex(addr), index=i,
                fde_lea_bytes=refs[va], rejected_neighbor=hex(adjacent),
                relocations=[dict(offset=o,kind=k,addend=d,width=8) for o,(k,d) in actual.items()])
            add(va,data,label+' adjacent tag','.data.rel.ro',
                dict(path=str(P/'records.json'),pointer=['tags',hex(va),'relocations']))
    for va, value in sorted(strings.items()):
        add(va,value,'Info tag string '+value.decode(),'.rodata')
    print(SHA, '9 tags 360 bytes, 18 RELATIVE,',len(strings),'strings',len(raw)-360,'bytes')
    print('Rejected per tag: adjacent body, changed index, adjacent variant pointer, shifted enum pointer, wrong kind, missing slot')
    return {'source.bin':bytes(raw), 'records.json':dict(target=SHA,tags=log),
            'candidates.json':dict(schema_version=1,windows=[],data_windows=rows)}

def main():
    import sys
    assert __debug__ and digest(NODE.read_bytes()) == SHA
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp)
        subprocess.run(['cargo','+1.95.0','rustc','--release','--locked','--offline',
            '-j2','--manifest-path',str(P/'Cargo.toml'),'--target-dir',tmp,
            '--','--emit=obj','-Ccodegen-units=1','-Copt-level=0'],check=True)
        obj, = (t/'release/deps').glob('info_tags*.o')
        subprocess.run(['ld','-shared','-Map',t/'map','-o',t/'tags.so',obj],check=True)
        with obj.open('rb') as o, (t/'tags.so').open('rb') as so, NODE.open('rb') as n:
            built = built_records(ELFFile(o), ELFFile(so), t/'map')
            outputs = compare(ELFFile(n),built)
        for name, value in outputs.items():
            data = value if isinstance(value,bytes) else (json.dumps(value,indent=2)+'\n').encode()
            if sys.argv[1:]==['--record']:
                (P/name).write_bytes(data)
            assert (P/name).read_bytes()==data, name

if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    main()
