"""RE-002 #3929. Resolve both sides of Serde identifier vtables offline."""
import hashlib
import json
from pathlib import Path
import struct
import sys
from collections import defaultdict

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from fde_extents import eh_frame_records, sections

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRIOR = {0x174c730, 0x17577e0, 0x1774c60, 0x4783180}
HEADER = struct.pack('<QQQ', 0, 0, 1)
PC32 = dict(offset=14, width=4, kind=2, addend=-4)
LABELS = ('field identifier', 'variant identifier')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(obj):
    """Use sh_link, sh_info and the relocation symbol's section and value."""
    require(obj[16:20] == b'\x01\x00\x3e\x00', 'expected AMD64 ET_REL')
    sec = sections(obj)
    base, = struct.unpack_from('<Q', obj, 40)
    step, = struct.unpack_from('<H', obj, 58)

    def chunk(i):
        s = sec[i]
        return obj[s['offset']:s['offset'] + s['size']]

    def links(i):
        return struct.unpack_from('<II', obj, base + i * step + 40)

    symtab, = [i for i, s in enumerate(sec) if s['type'] == 2]
    strings = chunk(links(symtab)[0])
    symbols = list(struct.iter_unpack('<IBBHQQ', chunk(symtab)))
    rels = defaultdict(list)
    tables = defaultdict(list)
    for i, s in enumerate(sec):
        if s['type'] != 4:
            continue
        link, owner = links(i)
        require(link == symtab, 'RELA link')
        for off, info, add in struct.iter_unpack('<QQq', chunk(i)):
            _, _, _, dst, value, _ = symbols[info >> 32]
            kind = info & 0xffffffff
            rels[owner].append((off, kind, add, dst, value))
            if (sec[owner]['name'].startswith('.data.rel.ro.') and
                    chunk(owner) == HEADER + bytes(8) and (off, kind, add, value) == (24, 1, 0, 0)):
                tables[dst].append(owner)

    result = {}
    for name, info, _, i, value, size in symbols:
        symbol = strings[name:strings.index(0, name)].decode()
        if info & 15 != 2 or 'serde_core..de..Expected$GT$3fmt' not in symbol or size != 25:
            continue
        code = chunk(i)
        require(sec[i]['flags'] & 4 and value == 0 and len(code) == size, 'STT_FUNC extent')
        (off, kind, add, dst, start), = rels[i]
        require((off, kind, add) == (14, 2, -4) and sec[dst]['name'].startswith('.rodata'), 'PC32')
        length, = struct.unpack_from('<I', code, 19)
        literal = chunk(dst)[start:start + length].decode()
        if literal in LABELS:
            table, = tables[i]
            require(len(rels[table]) == 1 and literal not in result, 'ambiguous vtable')
            result[literal] = dict(symbol=symbol, body=code.hex(), table=sec[table]['name'],
                                   literal_section=sec[dst]['name'], literal_offset=start)
    require(set(result) == set(LABELS), 'missing identifier')
    return result


def place(source, target, va, literal_va):
    metrics = compare(source, target, [PC32])
    placed = source[:14] + struct.pack('<i', literal_va - (va + 18)) + source[18:]
    require(metrics['relocation_qualified'] and placed == target, 'instruction or placement')
    return metrics['raw_difference_offsets']


def census(sources):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == TARGET, 'node #115 digest')
    sec = {s['name']: s for s in sections(image)}

    def read(name, va, n):
        s = sec[name]
        delta = va - s['address']
        require(0 <= delta <= s['size'] - n, name + ' bounds')
        pos = s['offset'] + delta
        return image[pos:pos+n]

    rela = sec['.rela.dyn']
    dr = sec['.data.rel.ro']
    fdes = {f['start']: f['end'] for f in eh_frame_records(image)[1]}
    slots = defaultdict(list)
    relocated = set()
    for slot, info, dest in struct.iter_unpack('<QQq', read('.rela.dyn', rela['address'], rela['size'])):
        if dr['address'] <= slot < dr['address'] + dr['size']:
            relocated.add(slot)
            if info == 8 and dest in fdes:
                slots[dest].append(slot)
    require(len(slots) == 13973, 'RELRO FDE census')
    records = []
    skipped = set()
    for va, refs in sorted(slots.items()):
        if fdes[va] - va != 25:
            continue
        code = read('.text', va, 25)
        for index, label in enumerate(LABELS):
            source = bytes.fromhex(sources[label]['body'])
            if source[:14] != code[:14] or source[18:] != code[18:]:
                continue
            literal = va + 18 + struct.unpack_from('<i', code, 14)[0]
            if read('.rodata', literal, len(label)) != label.encode():
                continue
            if va == 0x26a1780:
                require(refs == [0x64241d8] and read('.data.rel.ro', refs[0]-24, 24)
                        == struct.pack('<QQQ', 0, 16, 8), 'non-ZST control')
                continue
            for slot in refs:
                require(read('.data.rel.ro', slot-24, 24) == HEADER and
                        not relocated.intersection((slot-24, slot-16, slot-8)), 'receiver layout')
            if va in PRIOR:
                skipped.add(va)
                continue
            differences = place(source, code, va, literal)
            records.append(dict(start=va, end=fdes[va], source_offset=index*25,
                                source_body_sha256=sha(source), target_body_sha256=sha(code),
                                literal_va=literal, slots=sorted(refs), differences=differences))
    require(skipped == PRIOR and len(records) == 285, 'window set')
    return dict(target_sha256=TARGET, sources=sources, relocations=[PC32], records=records)


def report(result):
    print(HERE.name, TARGET)
    for i, label in enumerate(LABELS):
        rows = [r for r in result['records'] if r['source_offset'] == 25*i]
        print(label, len(rows), 'FDEs,', sum(len(r['slots']) for r in rows), 'slots,',
              len({r['literal_va'] for r in rows}), 'literal VAs,',
              sum(25-len(r['differences']) for r in rows), 'raw equal bytes')
    print('All PC32 placements reproduce complete 25-byte target bodies.')


if __name__ == '__main__':
    saved = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    for name in sys.argv[1:]:
        require(extract(Path(name).read_bytes()) == saved['sources'], 'object evidence')
    bodies = b''.join(bytes.fromhex(saved['sources'][k]['body']) for k in LABELS)
    require(bodies == (HERE / 'bodies.bin').read_bytes(), 'object excerpts')
    require(census(saved['sources']) == saved, 'target evidence')
    report(saved)
