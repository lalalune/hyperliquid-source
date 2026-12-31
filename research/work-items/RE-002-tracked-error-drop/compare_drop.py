"""Follow the boxed Error cleanup and vtable to the tracked JSON destructor."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots

HERE = Path(__file__).resolve().parent
DROP, BOX, IO, VT = 0x2ca3ba0, 0x27740f0, 0x2c96c90, 0x644eb40


def extract(run, mode):
    with ExitStack() as files:
        funcs = {}
        for p in sorted(Path('work/drop-path-115', run, mode).glob('*.rcgu.o')):
            elf = ELFFile(files.enter_context(p.open('rb')))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((elf, sym))

        def resolve(name):
            pair, = funcs[name.removeprefix('.text.')]
            return pair

        def record(pair, va):
            body, row = inspect(*pair, va)
            return body, dict(row, variant=mode)

        name, = [n for n in funcs if 'json_seed_abi5boxed17h' in n]
        box = resolve(name)
        outer, parent = record(box, BOX)
        assert parent['relocation_qualified']
        refs = {r['offset']: r for r in parent['relocations']}
        assert refs[77]['destination'] == hex(DROP) and refs[40]['destination'] == hex(VT)
        tracked = resolve(refs[77]['symbol'])
        assert 'serde_path_to_error..Error$LT$serde_json..error..Error' in tracked[1].name
        body, row = record(tracked, DROP)
        result = [(body, row), (outer, parent)]
        vt = refs[40]['symbol']
        v = constant(box[0], vt)
        assert len(v) == 88 and v[8:24] == read(VT+8, 16) == struct.pack('<QQ', 32, 8)
        fields = list(relocations(box[0], vt))
        assert [r['offset'] for r in fields] == [0, 24, 32, 40, 48, 56, 64, 72, 80]
        entries = {}
        for r in fields:
            i = r['offset']
            assert (r['kind'], r['addend']) == (1, 0)
            a = slots[VT+i]
            assert a in frames or (i == 40 and a == 0x644eb20)
            entries[i] = dict(r, destination=hex(a))
        parent['vtable'] = list(entries.values())
        assert entries[0]['symbol'] == refs[77]['symbol'] and slots[VT] == DROP
        if mode != 'split':
            assert entries[48]['symbol'] == entries[72]['symbol'] and slots[VT+48] == slots[VT+72]
        assert slots[slots[VT+40]] == DROP
        for i in (24, 32):
            result.append(record(resolve(entries[i]['symbol']), slots[VT+i]))
        assert len(body) == {'keep': 219, 'alone': 338, 'split': 215, 'newer': 219}[mode]
        if mode in ('keep', 'newer'):
            assert row['relocation_qualified']
            rel = row['relocations']
            io, = [r for r in rel if r['offset'] == 163]
            assert io['destination'] == hex(IO) and 'std..io..error..Error' in io['symbol']
            result.append(record(resolve(io['symbol']), IO))
            assert body[158:163] == bytes.fromhex('488d7b08e8')
            assert [r['relative'] for r in rel if r['symbol'] == '_rjem_je_sdallocx'] == ['0x635de30']*5
            assert rel[-1]['destination'] == '0x63f0a50'
            old = Path('research/work-items/RE-002-i3929-harness-same-extent-wave3/bodies.bin')
            candidate = old.read_bytes()[35499:35499+219]
            assert digest(candidate) == '6aeaa85cf71471b1ddd870b4375c7f2e21f2ca1ad686c2fc99b6356cd45d8968'
            assert [i for i in range(219) if body[i] != candidate[i]] == [159]
            assert candidate[159] == 0x8b
            for i in range(len(rel)):
                assert not compare(body, read(DROP, 219), rel[:i]+rel[i+1:])['relocation_qualified']
            for delta in (-1, 1):
                assert not compare(body, read(DROP+delta, 219), rel)['relocation_qualified']
            mask = {r['offset']+j for j in range(4) for r in rel}
            for i in set(range(219)) - mask:
                bad = body[:i] + bytes([body[i]^1]) + body[i+1:]
                assert not compare(bad, read(DROP, 219), rel)['relocation_qualified']
        return result


def main():
    assert len(sys.argv) in (3, 4) and sys.argv[1] != sys.argv[2]
    rows, data = [], bytearray()
    for mode in ('keep', 'alone', 'split', 'newer'):
        a, b = [extract(run, mode) for run in sys.argv[1:3]]
        assert a == b
        for body, r in a:
            rows.append(dict(r, source_offset=len(data)))
            data.extend(body)
            print(mode, hex(r['start']), len(body), r['end']-r['start'], r.get('raw_equal_bytes'),
                  r.get('equal_non_relocation_bytes'), r.get('relocation_qualified'))
    doc = dict(target_sha256=SHA, bodies_sha256=digest(data), records=rows)
    for name, raw in [('bodies.bin', data), ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[3:] == ['--write']:
            (HERE/name).write_bytes(raw)
        else:
            assert not sys.argv[3:] and (HERE/name).read_bytes() == raw


if __name__ == '__main__':
    main()
