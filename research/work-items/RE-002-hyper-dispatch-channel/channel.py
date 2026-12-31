"""Trace one Hyper request/response channel through its three cleanup edges."""
from contextlib import ExitStack
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, digest, frames, inspect, read
from check import node

HERE = Path(__file__).resolve().parent
VA = 0x2ccd860
KEYS = {4: '8c3a1b43c312fc25', 5: 'b9248e10f7b2262d'}
DROPS = {426: (0x2c92f60, 'UnboundedReceiver'), 436: (0x2c92d70, 'UnboundedSender'),
         460: (0x2c94570, 'ArcInner')}


def build(folder, units):
    paths = sorted(Path('work', folder, 'release/deps').glob(
        'hl_hf_probe-'+KEYS[units]+'.hl_hf_probe.*-cgu.*.rcgu.o'))
    assert len(paths) == units
    with ExitStack() as stack:
        funcs = {}
        for obj in paths:
            elf = ELFFile(stack.enter_context(obj.open('rb')))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs.setdefault(s.name, []).append((elf, s))
        (pair,) = [v for k, pairs in funcs.items() if k.startswith('_ZN5hyper6client8dispatch7channel17h')
                   for v in pairs if v[1]['st_size'] == 478]
        body, row = inspect(*pair, VA)
        if units == 5:
            assert len(row['non_relocation_difference_offsets']) == 87
            return body, row
        assert row['relocation_qualified'] and len(row['relocations']) == 13
        drops = []
        fields = {r['offset']: r for r in row['relocations']}
        for off, (a, fragment) in DROPS.items():
            r = fields[off]
            assert r['destination'] == hex(a) and r['kind'] == 4
            assert fragment in r['symbol'] and 'dispatch..Envelope' in r['symbol']
            child, = funcs[r['symbol']]
            _, drop = inspect(*child, a)
            assert drop['relocation_qualified'] and len(drop['relocations']) == 5
            drops.append(drop)
        for drop in drops[:2]:
            assert [r['relative'] for r in drop['relocations'][1:3]] == ['0x2e8a390']*2
        assert [r['destination'] for r in drops[2]['relocations'][:2]] == ['0x2ccf590', '0x2c8fcf0']
        for off, name, addr in [(28, '_rjem_malloc', 0x6355830), (290, '_rjem_malloc', 0x6355830),
                                (226, '_rjem_mallocx', 0x63577f0)]:
            assert fields[off]['symbol'] == name and fields[off]['relative'] == hex(addr)
        for off in (374, 392, 408):
            assert 'handle_alloc_error' in fields[off]['symbol'] and fields[off]['relative'] == '0x141e251'
        assert fields[468]['destination'] == '0x63f0a50'
        assert fields[444]['relative'] == fields[474]['relative'] == '0x1680cab'
        target = ELFFile(BytesIO(node))
        copy = fields[256]
        rel, = [r for r in target.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == int(copy['destination'], 16)]
        sym = target.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym'])
        assert rel['r_info_type'] == 6 and sym.name == copy['symbol'] == 'memcpy'
        copy.update(dynamic_symbol=sym.name, dynamic_kind=6)
        return body, dict(row, drops=drops, source_offset=0)


def main():
    builds = {}
    for units in KEYS:
        first, second = [build(f, units) for f in ('i12outboxed', 'i12repeatboxed')]
        assert first == second
        builds[units] = first
        for r in [first[1], *first[1].get('drops', [])]:
            print(units, hex(r['start']), r['end']-r['start'], 'raw', r['raw_equal_bytes'],
                  'fixed', r['equal_non_relocation_bytes'], 'diff', len(r['non_relocation_difference_offsets']),
                  'fields', len(r['relocations']), 'LSDA', len(r['lsda'])//2 if 'lsda' in r else 'unchecked')
    body, row = builds[4]
    packet = HERE.parent/'RE-002-i3929-harness-same-extent-census'
    old = json.loads((packet/'census.json').read_bytes())['records'][1254]
    assert old['start'] == VA and old['end'] == VA+478
    pos = old['source_offset']
    previous = (packet/'bodies.bin').read_bytes()[pos:pos+478]
    assert digest(previous) == old['source_body_sha256']
    prior = compare(previous, read(VA, 478), old['relocations'])
    diff = [i for i in range(478) if body[i] != previous[i]]
    print('0.14.29 prior', prior['raw_equal_bytes'], 'differences', diff)
    assert diff == prior['non_relocation_difference_offsets'] == [23, 48, 55, 387]
    for i, size in ((22, 0x2420), (47, 0x2410), (54, 0x2400), (386, 0x2420)):
        assert struct.unpack_from('<I', body, i)[0] == size
        assert struct.unpack_from('<I', previous, i)[0] == size+256
    pc = 0x2b4356b
    direct = read(pc, 5, '.text')
    assert 0x2b43290 <= pc < frames[0x2b43290]['end'] and direct[0] == 0xe8
    assert pc+5+struct.unpack_from('<i', direct, 1)[0] == VA
    print('caller', hex(pc), direct.hex(), 'target', hex(VA))
    record = dict(target_sha256=SHA, records=[dict(row, control=builds[5][1])],
                  prior=dict(source_body_sha256=digest(previous), **prior),
                  call=dict(pc=pc, raw=direct.hex(), caller=frames[0x2b43290]))
    for name, data in [('bodies.bin', body), ('records.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
