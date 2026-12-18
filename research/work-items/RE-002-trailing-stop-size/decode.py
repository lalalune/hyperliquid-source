"""Verify Serde's post-ThinLTO content reader, including the two size paths."""
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h2-client-eos')
from poll import SHA, compare, digest, frames, read, slots, unwind, text, relocations

HERE = Path(__file__).resolve().parent
re010 = runpy.run_path('research/work-items/RE-010-p15-trailing-stop-content-partial/compare.py')['RE010']
image = re010.Image(Path('artifacts/node/115/hl-node').read_bytes())
VA = 0x3a8cb60
TARGET = image.body(VA)
assert len(TARGET) == 6157 and TARGET[6078:6080] == bytes.fromhex('08d8')
CS = Cs(CS_ARCH_X86, CS_MODE_64)
STARTS = {i.address for i in CS.disasm(TARGET, VA)}
for parent, site in [(0x36b8c90, 0x36bad90), (0x36bf4f0, 0x36c1d71)]:
    ins, = [i for i in CS.disasm(image.body(parent), parent) if i.address == site]
    assert ins.mnemonic == 'call' and ins.op_str == hex(VA)


def resolve(a, r):
    i = r['offset']
    assert r['kind'] in (2, 4, 9) and r['width'] == 4
    addr = image.operand(a, i)
    return slots.get(addr, addr) if r['kind'] == 9 else addr


def objects(directory):
    funcs, shared = {}, {}
    paths = sorted((Path(directory)/'out/release/deps').glob('content-*.deps_content-*.rcgu.o.rcgu.o'))
    assert len(paths) == 16
    for path in paths:
        items, external = re010.read_object(path)
        shared.update(external)
        for name, code, fields in items:
            funcs.setdefault(name, []).append((code, fields, path))
    return funcs, shared


def measure(directory):
    funcs, shared = objects(directory)
    (symbol, body, pairs, path), = [
        (n, b, refs, p) for n, items in funcs.items()
        if 'ContentDeserializer' in n and 'deserialize_struct' in n
        for b, refs, p in items if len(b) == len(TARGET)]
    with path.open('rb') as f:
        elf = ELFFile(f)
        sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(symbol)
        section = elf.get_section(sym['st_shndx'])
        assert sym['st_info']['type'] == 'STT_FUNC' and section.data() == body
        cfi, lsda = unwind(elf, section.name, len(body))
        meta = {}
        for x in text(elf, sym)[2]:
            i, name = x['offset'], x['symbol']
            if i not in (310, 1808, 1868, 4025, 4641, 4680, 5430, 5499):
                continue
            obj = elf.get_section_by_name(name)
            if obj is None:
                entry, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
                if entry['st_shndx'] == 'SHN_UNDEF':
                    continue
                obj = elf.get_section(entry['st_shndx'])
            rel, = relocations(elf, obj.name)
            meta[str(i)] = dict(raw=obj.data().hex(), field=rel)

    helpers = {}

    def edges(a, fields):
        result = []
        for fix, value in fields:
            addr = resolve(a, fix)
            key = hex(addr)
            if value[0] == 'symbol' and value[1] in shared and fix['kind'] == 2:
                value = shared[value[1]](fix['addend'])
            result.append(dict(fix, destination=key, referent=list(value)))
            if a not in (VA, 0x3989910, 0x3a9c8b0) or value[0] != 'symbol':
                continue
            choices = funcs.get(value[1], [])
            if len(choices) > 1 and a == VA:
                choices = [item for item in choices if item[2] == path]
            if addr not in frames or len(choices) != 1:
                continue
            b, refs, _ = choices[0]
            if len(b) != frames[addr]['end'] - addr:
                assert addr == 0x3a9c8b0 and len(b) == 401 and 'deserialize_string' in value[1]
                result[-1]['rejected_length'] = len(b)
                result[-1]['rejected_sha256'] = digest(b)
                continue
            if key in helpers:
                assert b.hex() == helpers[key]['code']
                continue
            kid = helpers[key] = dict(symbol=value[1], code=b.hex())
            kid['relocations'] = edges(addr, refs)
        return result

    return body, dict(symbol=symbol, start=VA, end=VA+len(body), frame=frames[VA],
                      source_body_sha256=digest(body), target_body_sha256=digest(TARGET),
                      cfi=cfi.hex(), lsda=lsda.hex(), metadata=meta, relocations=edges(VA, pairs), helpers=helpers)


def validate(code, row):
    assert row['frame'] == frames[VA] and (row['start'], row['end']) == (VA, VA+len(TARGET))
    assert row['source_body_sha256'] == digest(code) and row['target_body_sha256'] == digest(TARGET)
    assert code[6078:6080] in [bytes.fromhex('08d8'), bytes.fromhex('08c3')]
    eh = frames[VA]['fde']
    raw = read(eh, int.from_bytes(read(eh, 4),'little')+4, '.eh_frame')
    assert raw[16] == 4 and raw[21:].rstrip(b'\0') == bytes.fromhex(row['cfi']).rstrip(b'\0')
    lsda = bytes.fromhex(row['lsda'])
    assert lsda and read(frames[VA]['lsda'],len(lsda)) == lsda
    fields, jumps, kids = set(), set(), row['helpers']
    for k,h in [(hex(VA),row), *kids.items()]:
        a = int(k,16)
        b = code if a == VA else bytes.fromhex(h['code'])
        target = image.body(a)
        for r in h['relocations']:
            i = r['offset']
            assert b[i:i+4] == bytes(4)
            dst = r['destination']
            if len(b) == len(target):
                assert hex(resolve(a, r)) == dst
            if a != VA:
                continue
            kind, value = r['referent']
            if kind in ('bytes', 'strings', 'table'):
                assert re010.refers(image, a, i, (kind,value))
            if kind == 'bytes':
                fields.add(bytes.fromhex(value))
            if kind == 'table':
                base = int(dst,16)
                for index, offset in enumerate(value[:15 if i == 559 else 6]):
                    assert VA+offset in STARTS
                    jumps.add(base+4*index)
        if len(b) == len(target):
            result = compare(b,target,h['relocations'])
            if a == VA:
                assert len(h['relocations']) == 146
                assert not compare(b,target,h['relocations'][1:])['relocation_qualified']
                assert not compare(b,bytes([target[0]^1])+target[1:],h['relocations'])['relocation_qualified']
                assert not compare(b,read(a+1,len(b)),h['relocations'])['relocation_qualified']
            else:
                assert result['relocation_qualified'], (k, result['non_relocation_difference_offsets'][:5])
    assert set(b'asset isBuy sz reduceOnly retracement activationPx'.split()) <= fields
    assert len(jumps) == 33
    for field, entry in row['metadata'].items():
        i = int(field)
        addr, = [int(r['destination'],16) for r in row['relocations'] if r['offset'] == i]
        raw = bytes.fromhex(entry['raw'])
        rel = entry['field']
        assert rel['kind'] == 1 and rel['addend'] == 0
        if i in (4641, 5499):
            assert len(raw) == 24 and rel['offset'] == 0
            assert raw[16:] == read(addr+16,8)
            assert struct.unpack('<II',raw[16:]) == ((1716,31) if i == 4641 else (1641,21))
            assert read(slots[addr],61).endswith(b'serde/src/private/de.rs')
        else:
            assert len(raw) == 32 and rel['offset'] == 24
            assert raw[:24] == read(addr,24) and slots[addr+24] in frames
    print(row['variant'],len(kids),len(jumps),len(lsda),compare(code,TARGET,row['relocations'])['non_relocation_difference_offsets'][:5])
    assert len(kids) == 18 and len(lsda) == 240
    assert {4641,5499} <= set(map(int,row['metadata']))
    for a, offsets, dst in [(VA,[1299,3807],0x3a9c8b0),(VA,[1680,5116],0x3989910),
                            (0x3989910,[85,129],0x3a9c8b0),(0x3a9c8b0,[84,138,186],0x398c560)]:
        refs = (row if a == VA else kids[hex(a)])['relocations']
        calls = [r for r in refs if r['destination'] == hex(dst)]
        assert [r['offset'] for r in calls] == offsets
        for r in calls:
            if row['variant'] == 'string' and a == VA and dst == 0x3a9c8b0:
                assert r['rejected_length'] == 401
                assert r['rejected_sha256'] == digest(bytes.fromhex(kids['0x398c560']['code']))
                assert r['referent'][1] == kids['0x398c560']['symbol']
            else:
                assert r['referent'] == ['symbol',kids[hex(dst)]['symbol']]
    stats = compare(code,TARGET,row['relocations'])
    assert stats['non_relocation_difference_offsets'] == ([6079] if row['variant']=='base' else [])
    assert all(row[k] == v for k,v in stats.items())
    print('raw',stats['raw_equal_bytes'],'fixed',stats['equal_non_relocation_bytes'],
          'helpers',sum(len(bytes.fromhex(h['code'])) for h in kids.values()))


def build():
    blob, rows = bytearray(), []
    for variant in ('visitor','base','string'):
        code, row = measure(Path('work/trail-115')/variant)
        if variant == 'visitor':
            assert (code,row) == measure('work/trail-115/visitor2')
        row.update(variant=variant, source_offset=len(blob), **compare(code,TARGET,row['relocations']))
        blob.extend(code)
        rows.append(row)
    return bytes(blob), dict(target_sha256=SHA, records=rows, bodies_sha256=digest(blob))


if __name__ == '__main__':
    binary, record = HERE/'bodies.bin', HERE/'records.json'
    assert sys.argv[1:] in ([],['--write'],['--replay'])
    if '--replay' in sys.argv:
        blob, doc = binary.read_bytes(), json.loads(record.read_bytes())
    else:
        blob, doc = build()
    assert doc['target_sha256'] == SHA and digest(blob) == doc['bodies_sha256']
    assert [r['variant'] for r in doc['records']] == ['visitor','base','string']
    assert len(blob) == 3*len(TARGET)
    for index, row in enumerate(doc['records']):
        i = row['source_offset']
        assert i == index*len(TARGET)
        validate(blob[i:i+len(TARGET)],row)
    if '--write' in sys.argv:
        binary.write_bytes(blob)
        record.write_text(json.dumps(doc,sort_keys=True,indent=1)+'\n')
    else:
        assert binary.read_bytes() == blob and json.loads(record.read_bytes()) == doc
