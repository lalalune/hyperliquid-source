"""Follow the ordered JSON clone cycle from saved post-ThinLTO objects."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-h1-reader-import',
                'research/work-items/RE-002-i3929-json-collect-seq-p10']
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots
from json_seq_elf import Objects

HERE = Path(__file__).resolve().parent
ROOT, SLICE, BUCKET = 0x15537a0, 0x15e76b0, 0x15e7460


def extract(run, mode):
    folder = Path('work/map-clone-115', run, mode)
    with ExitStack() as files:
        funcs = {}
        for path in sorted(folder.glob('*.rcgu.o')):
            stream = files.enter_context(path.open('rb'))
            if stream.read(4) != b'\x7fELF':
                continue
            obj = ELFFile(stream)
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((obj, sym))

        def record(name, a):
            pair, = funcs[name.removeprefix('.text.')]
            body, row = inspect(*pair, a)
            return body, dict(row, variant=mode)

        def ref(row, offset):
            r, = [r for r in row['relocations'] if r['offset'] == offset]
            return r

        def follow(row, offset, a):
            field = ref(row, offset)
            assert field['destination'] == hex(a)
            return record(field['symbol'], a)

        name, = [n for n in funcs if 'IndexMapCore' in n and '5clone17h' in n]
        code, root = record(name, ROOT)
        result = [(code, root)]
        loc, = [value for _, (kind, value) in Objects(folder).operands(name) if kind == 'location']
        assert 'hashbrown-0.15.' in loc[0]
        root['location'] = [loc[0].split('/')[-4:], *loc[1:]]
        if mode == 'negative':
            assert len(code) == 243 and 'hashbrown-0.15.5' in loc[0]
            assert 'reserve_entries' in ref(root, 132)['symbol']
            return result
        assert root['relocation_qualified'] and len(code) == 424
        assert ref(root, 365)['destination'] == '0x63fe020'
        size, line, col = struct.unpack('<QII', read(0x63fe028, 16))
        assert read(slots[0x63fe020], size).endswith(b'z_vendor/hashbrown-0.15.2/src/raw/mod.rs')
        assert loc[0].endswith('hashbrown-0.15.2/src/raw/mod.rs') and [line, col] == loc[1:] == [1252, 9]

        obj, _ = funcs[name][0]
        lo, hi = ref(root, 32), ref(root, 20)
        assert lo['symbol'] == hi['symbol'] and (lo['addend'], hi['addend']) == (-4, 12)
        assert lo['destination'] == hi['destination'] == '0x63fdc98'
        sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(lo['symbol'])
        ptr, = relocations(obj, obj.get_section(sym['st_shndx']).name)
        assert (ptr['offset'], ptr['kind'], ptr['addend']) == (0, 1, 0)
        assert constant(obj, lo['symbol']) == read(0x63fdc98, 32) == bytes(32)
        assert constant(obj, ptr['symbol']) == read(slots[0x63fdc98], 16) == b'\xff'*16
        root['empty_control'] = dict(ptr, destination=hex(slots[0x63fdc98]))

        seq = follow(root, 174, SLICE)
        bucket = follow(seq[1], 759, BUCKET)
        assert 'SpecCloneIntoVec' in seq[1]['symbol'] and 'indexmap..Bucket' in bucket[1]['symbol']
        for pair, off in [(seq, 507), (bucket, 286)]:
            assert pair[1]['relocation_qualified']
            r = ref(pair[1], off)
            assert r['symbol'].removeprefix('.text.') == name and r['destination'] == hex(ROOT)
            elf, _ = funcs[pair[1]['symbol']][0]
            table, = [f for f in pair[1]['relocations'] if f['symbol'].startswith('.rodata.')]
            jumps = list(relocations(elf, table['symbol']))
            assert [j['offset'] for j in jumps] == list(range(0, 24, 4))
            assert all(j['kind'] == 2 and j['symbol'] == '.text.'+pair[1]['symbol'] for j in jumps)
            offsets = [j['addend']-j['offset'] for j in jumps]
            base = int(table['destination'], 16)
            assert offsets == [base+v-pair[1]['start'] for v in struct.unpack('<6i', read(base, 24))]
            pair[1]['jump_offsets'] = offsets
        assert ref(root, 258)['symbol'] == ref(root, 329)['symbol']
        assert ref(root, 329)['destination'] == '0x14cab60'
        assert 'serde_json..value..Value' in ref(root, 406)['symbol']
        result.extend([seq, bucket])
        for row, off, a in [(root, 258, 0x14cab60), (root, 77, 0x1552bf0), (root, 406, 0x154eac0),
                            (seq[1], 128, 0x15dda60), (seq[1], 411, 0x153d940),
                            (seq[1], 903, 0x14cac50), (seq[1], 973, 0x15e0ba0)]:
            result.append(follow(row, off, a))

        fields = root['relocations']
        t = read(ROOT, 424)
        for i in range(len(fields)):
            assert not compare(code, t, fields[:i]+fields[i+1:])['relocation_qualified']
        for delta in (-1, 1):
            assert not compare(code, read(ROOT+delta, 424), fields)['relocation_qualified']
        mask = {r['offset']+j for r in fields for j in range(4)}
        for i in set(range(424))-mask:
            bad = code[:i]+bytes([code[i]^1])+code[i+1:]
            assert not compare(bad, t, fields)['relocation_qualified']
        return result


def main():
    assert len(sys.argv) in (3, 4) and sys.argv[1] != sys.argv[2]
    rows, data = [], bytearray()
    for mode in ('probe', 'later', 'negative'):
        first, second = [extract(tag, mode) for tag in sys.argv[1:3]]
        assert first == second
        for body, row in first:
            rows.append(dict(row, source_offset=len(data)))
            data.extend(body)
            print(mode, hex(row['start']), len(body), row['end']-row['start'],
                  row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'),
                  row.get('relocation_qualified'))
    doc = dict(target_sha256=SHA, bodies_sha256=digest(data), records=rows)
    for name, raw in [('bodies.bin', data), ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[3:] == ['--write']:
            (HERE/name).write_bytes(raw)
        else:
            assert not sys.argv[3:] and (HERE/name).read_bytes() == raw


if __name__ == '__main__':
    main()
