"""Static #115 formatter comparison, including the two levels of tables."""
import argparse
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records, sections

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIELDS = [dict(offset=p, width=4, kind=2, addend=-4) for p in (9, 20)]
COUNT = dict(initiator=3, stream=12, explain=12, io_kind=42, user=13, short=11)


def extract(folder):
    """Recover the two PC32 symbols, then follow each table relocation to a literal."""
    from elftools.elf.elffile import ELFFile
    result = {}
    for cfg in ('single', 'paired'):
        obj, = (folder / cfg).glob('switch.switch.*.o')
        raw = obj.read_bytes()
        elf = ELFFile(io.BytesIO(raw))
        symbols = elf.get_section_by_name('.symtab')

        def resolve(r):
            sym = symbols.get_symbol(r['r_info_sym'])
            return elf.get_section(sym['st_shndx']), sym['st_value'] + r['r_addend']

        def relocs(sec):
            rel = elf.get_section_by_name('.rela' + sec.name)
            require(elf.get_section(rel['sh_info']).name == sec.name, 'RELA section')
            return list(rel.iter_relocations())

        for key in (COUNT if cfg == 'single' else ('initiator', 'stream')):
            direct = cfg == 'paired'
            name = {'initiator': 'Initiator', 'stream': 'StreamError'}[key] if direct else key
            fn, = [s for s in symbols.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
                   and (('switch..' + name + '$u20$as$u20$core..fmt..Debug') in s.name
                        if direct else s.name == name)]
            sec = elf.get_section(fn['st_shndx'])
            require(fn['st_value'] == 0 and fn['st_size'] == sec.data_size, 'STT_FUNC')
            fields = relocs(sec)
            require([(r['r_offset'], r['r_info_type'], resolve(r)[1]) for r in fields]
                    == [(9, 2, -4), (20, 2, -4)], 'text references')
            lengths, pointers = [resolve(r)[0] for r in fields]
            width = 8 if direct else 4
            require(lengths.name.startswith('.rodata.') and lengths.data_size == COUNT[key]*8
                    and pointers.name.startswith('.data.rel.ro.' if direct else '.rodata.')
                    and pointers.data() == bytes(COUNT[key]*width), 'table extents')
            texts = []
            for i, r in enumerate(relocs(pointers)):
                off = width*i
                require(r['r_offset'] == off and r['r_info_type'] == (1 if direct else 2),
                        'table relocation')
                literal, start = resolve(r)
                if not direct:
                    start -= off  # The object PC32 addend cancels the entry offset.
                length, = struct.unpack_from('<Q', lengths.data(), 8*i)
                require(literal.name.startswith('.rodata.') and 0 <= start
                        and start+length <= literal.data_size, 'literal extent')
                texts.append(literal.data()[start:start+length].decode('ascii'))
            require(len(texts) == COUNT[key], 'entry count')
            result[key + ('_direct' if direct else '')] = dict(
                symbol=fn.name, object_sha256=digest(raw), text=sec.data().hex(),
                tables=[lengths.name, pointers.name], labels=texts)
    return result


def place(source, address, lengths, pointers):
    body = bytearray.fromhex(source['text'])
    for field, base in zip(FIELDS, (lengths, pointers)):
        off = field['offset']
        require(body[off:off+4] == bytes(4), 'nonzero PC32 input')
        struct.pack_into('<i', body, off, base + field['addend'] - address - off)
    return bytes(body)


def check_table(labels, direct, lengths, pointers, read, reloc):
    expected = b''.join(struct.pack('<Q', len(s)) for s in labels)
    require(expected == read('.rodata', lengths, len(expected)), 'length table')
    addresses = []
    for i, label in enumerate(labels):
        if direct:
            slot = pointers + 8*i
            require(reloc.get(slot, (0,))[0] == 8, 'expected RELATIVE')
            va = reloc[slot][1]
            require(read('.data.rel.ro', slot, 8) == bytes(8), 'unapplied RELA')
        else:
            delta, = struct.unpack('<i', read('.rodata', pointers+4*i, 4))
            va = pointers + delta
        require(read('.rodata', va, len(label)) == label.encode('ascii'), 'literal')
        addresses.append(va)
    return addresses


def replay(sources):
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == TARGET, 'node digest')
    secs = {s['name']: s for s in sections(node)}
    ends = {r['start']: r['end'] for r in eh_frame_records(node)[1]}

    def read(name, va, length):
        sec = secs[name]
        pos = va - sec['address']
        require(0 <= pos and pos + length <= sec['size'], 'outside ' + name)
        p = sec['offset'] + pos
        return node[p:p+length]

    rela = secs['.rela.dyn']
    reloc = {a: (info, add) for a, info, add in struct.iter_unpack(
        '<QQq', read('.rela.dyn', rela['address'], rela['size']))}
    require(len(reloc)*24 == rela['size'], 'duplicate relocation')
    records, output = [], bytearray()
    with (HERE / 'placements.tsv').open() as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            a, l, p = (int(row[k], 16) for k in ('start', 'lengths', 'strings'))
            key = row['probe']
            direct = key.endswith('_direct')
            src = sources[key]
            require(len(src['labels']) == COUNT[key.removesuffix('_direct')], 'variant count')
            size = 44 if direct else 47
            require(ends[a] == a+size, 'FDE extent')
            native = read('.text', a, size)
            body = place(src, a, l, p)
            require(body == native, 'linked code')
            addresses = check_table(src['labels'], direct, l, p, read, reloc)
            slots = sorted(s for s, r in reloc.items() if r == (8, a)
                           and secs['.data.rel.ro']['address'] <= s <
                           secs['.data.rel.ro']['address']+secs['.data.rel.ro']['size'])
            align = 1 if direct else 8
            for slot in slots:
                require(read('.data.rel.ro', slot-24, 24) == struct.pack('<QQQ', 0, align, align)
                        and not any(q in reloc for q in range(slot-24, slot, 8)), 'trait header')
            records.append(dict(start=a, end=ends[a], probe=key, source_offset=len(output),
                                comparison=compare(bytes.fromhex(src['text']), native, FIELDS),
                                target_sha256=digest(native), literals=addresses, slots=slots))
            output.extend(body)
    require(len({r['start'] for r in records}) == 16 and len(output) == 737, 'cohort')
    return dict(target=TARGET, sources=sources, fields=FIELDS, records=records), bytes(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data, linked = HERE / 'records.json', HERE / 'linked.bin'
    require(not args.write or args.objects, 'regeneration requires both Rust objects')
    sources = extract(args.objects) if args.objects else json.loads(data.read_bytes())['sources']
    result, bodies = replay(sources)
    if args.write:
        data.write_text(json.dumps(result, indent=2) + '\n', encoding="utf-8")
        linked.write_bytes(bodies)
    require(result == json.loads(data.read_bytes()) and bodies == linked.read_bytes(), 'replay')
    rows = result['records']
    print(len(rows), 'FDEs,', len(bodies), 'equal placed bytes,',
          sum(len(r['literals']) for r in rows), 'labels,',
          sum(len(r['slots']) for r in rows), 'method slots')


if __name__ == '__main__':
    main()
