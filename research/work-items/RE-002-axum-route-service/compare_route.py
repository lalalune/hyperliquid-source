"""Check a Tower BoxCloneService and follow its Axum handler cleanup on #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots, text
sys.path.insert(0, 'research/work-items/RE-002-tls-shutdown-conversion')
from replay import controls

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'RE-002-i3929-harness-same-extent-census'
BOX, CLONE, DROP, ROUTE = 0x2dd6b50, 0x2e33360, 0x2df3380, 0x2dfa5b0
VT, READY, CALL, POLL = 0x64513f8, 0x2e4c680, 0x2e4c860, 0x2e3ed10
SHARED, UNIT = 0x2ded680, 0x5a8d2d0
TAGS = {BOX: 'route_probe5boxed17', CLONE: '9clone_box17',
        DROP: 'drop_in_place$LT$tower..util..map_future..MapFuture$LT$tower',
        ROUTE: 'ptr68drop_in_place$LT$route_probe..route..', SHARED: 'drop_in_place$LT$route_state..Shared'}


def previous(a):
    rec, = [r for r in json.loads((OLD/'census.json').read_bytes())['records'] if r['start'] == a]
    i = rec['source_offset']
    old = (OLD/'bodies.bin').read_bytes()[i:i+84]
    target = read(a, 84, '.text')
    assert digest(old) == rec['source_body_sha256'] and digest(target) == rec['target_body_sha256']
    result = compare(old, target, rec['relocations'])
    assert result['non_relocation_difference_offsets'] == [5, 6, 8, 9, 10, 11]
    return result


def edge(a, site, opcode, dest):
    b = read(site, len(opcode)+4, '.text')
    assert a <= site and site+len(b) <= frames[a]['end']
    assert b.startswith(opcode) and site+len(b)+struct.unpack('<i', b[-4:])[0] == dest
    return dict(caller=a, site=site, instruction=b.hex(), destination=dest)


def load(stack, base):
    funcs = {}
    for path in sorted(base.glob('*.o')):
        elf = ELFFile(stack.enter_context(path.open('rb')))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                assert s.name not in funcs
                funcs[s.name] = (elf, s)
    return funcs


def symbol(funcs, tag):
    name, = [k for k in funcs if tag in k]
    return name


def table(elf, name, n):
    raw = constant(elf, name)
    assert len(raw) == n and raw[:8] == bytes(8) and raw[16:24] == struct.pack('<Q', 8)
    assert raw[24:] == bytes(n-24)
    refs = list(relocations(elf, name))
    assert all(r['kind'] == 1 and r['addend'] == 0 for r in refs)
    assert [r['offset'] for r in refs] == [0, *range(24, n, 8)]
    return dict(symbol=name, raw=raw.hex(), size=int.from_bytes(raw[8:16], 'little'), fields=refs)


def binding(r):
    return int(r.get('relative', r['destination']), 16)


def label(r):
    return r['symbol'].removeprefix('.text.')


def build(run):
    base = Path('work/axum-route-115')/run
    blob = bytearray()
    with ExitStack() as stack:
        funcs = load(stack, base/'split')
        names = {a: symbol(funcs, tag) for a, tag in TAGS.items()}
        rows = {}

        def save(f, name, a):
            code, row = inspect(*f[name], a)
            row['source_offset'] = len(blob)
            blob.extend(code)
            if row.get('relocation_qualified'):
                row['controls'] = controls(row, code)
            return row

        for a, name in names.items():
            row = save(funcs, name, a)
            assert row['relocation_qualified']
            if a in (DROP, ROUTE):
                row['prior'] = previous(a)
            rows[a] = row
        assert names[DROP] != names[ROUTE]
        assert rows[DROP]['source_body_sha256'] == rows[ROUTE]['source_body_sha256']
        fields = rows[DROP]['relocations']
        assert fields == rows[ROUTE]['relocations']
        assert [binding(r) for r in fields] == [SHARED, UNIT, UNIT, 0x63f0a50, 0x1680cab]
        assert label(fields[0]) == names[SHARED]
        assert label(fields[1]) == label(fields[2]) and 'drop_slow' in label(fields[1])
        assert fields[1]['destination'] == fields[2]['destination'] == '0x64e72f0'
        assert label(fields[3]) == '_Unwind_Resume' and 'panic_in_cleanup' in label(fields[4])
        shared_refs = rows[SHARED]['relocations']
        assert [binding(r) for r in shared_refs] == [
            0x5a8e4c0, 0x5a8bec0, UNIT, 0x5a8bec0, UNIT, 0x63f0a50, 0x1680cab]
        assert shared_refs[1]['symbol'] == shared_refs[3]['symbol']
        assert shared_refs[2]['symbol'] == shared_refs[4]['symbol']
        helpers = [save(funcs, label(r), binding(r)) for r in [fields[1], *shared_refs[:3]]]
        assert [r['source_length'] for r in helpers] == [30, 57, 154, 30]
        assert all(h.get('extent_mismatch') for h in helpers[1:3])
        for h in [helpers[0], helpers[-1]]:
            assert h['relocation_qualified'] and binding(h['relocations'][0]) == 0x635de30
            assert label(h['relocations'][0]) == '_rjem_sdallocx'

        # Both constructors take the address of the same table in this CGU.
        for a in (BOX, CLONE):
            refs = rows[a]['relocations']
            assert [binding(r) for r in refs] == [0x6355830, VT, 0x141e251, DROP, 0x63f0a50, 0x1680cab]
            assert label(refs[0]) == '_rjem_malloc' and 'handle_alloc_error' in label(refs[2])
            assert label(refs[3]) == names[DROP] and label(refs[4]) == '_Unwind_Resume'
            assert 'panic_in_cleanup' in label(refs[5])
        elf = funcs[names[BOX]][0]
        assert funcs[names[CLONE]][0] is elf
        key = rows[BOX]['relocations'][1]['symbol']
        assert key == rows[CLONE]['relocations'][1]['symbol']
        vt = table(elf, key, 48)
        assert vt['size'] == 40 and read(VT+8, 16, '.data.rel.ro') == struct.pack('<QQ', 40, 8)
        vt['target'] = VT
        for r, a in zip(vt['fields'], (DROP, READY, CALL, CLONE)):
            assert slots[VT+r['offset']] == a
            r['target'] = a
            if a in (DROP, CLONE):
                assert label(r) == names[a]
        ready, call = [label(r) for r in vt['fields'][1:3]]
        assert '10poll_ready' in ready and '4call17' in call and 'MapFuture' in call
        _, code, rel = text(*funcs[ready])
        assert not rel and frames[READY]['end'] == READY+3 and read(READY, 3, '.text') == code
        vt['ready_hex'] = code.hex()
        method = save(funcs, call, CALL)
        assert method['relocation_qualified'] and method['source_length'] == 347
        assert [binding(r) for r in method['relocations']] == [
            0x64df508, 0x6355830, 0x64df508, 0x6452f58, 0x2e06920, 0x6355830, 0x6452548,
            0x141e251, 0x141e251, 0x2dfd210, 0x1680cab, 0x2e04bc0, 0x63f0a50, 0x1680cab]
        calls = method['relocations']
        assert label(calls[0]) == label(calls[2]) == 'memcpy'
        assert label(calls[1]) == label(calls[5]) == '_rjem_malloc'
        assert label(calls[7]) == label(calls[8]) and 'handle_alloc_error' in label(calls[7])
        assert label(calls[10]) == label(calls[13]) and 'panic_in_cleanup' in label(calls[10])
        assert label(calls[12]) == '_Unwind_Resume'
        tables = [table(elf, r['symbol'], 32) for r in method['relocations']
                  if r['kind'] == 2 and 'data.rel.ro' in r['symbol']]
        assert [t['size'] for t in tables] == [1760, 32]
        for t, va, size, poll in zip(tables, (0x6452f58, 0x6452548), (1760, 32), (POLL, 0x2cf1200)):
            assert struct.unpack('<QQ', read(va+8, 16)) == (size, 8) and slots[va+24] == poll
            t.update(target=va, target_size=size, target_poll=poll, target_drop=slots[va])
        pollname = label(tables[0]['fields'][1])
        assert 'axum..handler..Handler' in pollname
        closure_refs = [r for r in text(*funcs[pollname])[2] if label(r) == names[ROUTE]]
        assert len(closure_refs) == 2 and frames[POLL]['end'] == 0x2e414d3
        method.update(future_tables=tables, source_poll_closure_refs=closure_refs,
                      target_edges=[edge(CALL, 0x2e4c91b, b'\x48\x8d\x05', 0x6452f58),
                                    edge(CALL, 0x2e4c953, b'\x48\x8d\x15', 0x6452548),
                                    edge(POLL, 0x2e414b3, b'\xe8', ROUTE)])
        assert read(0x2e414ac, 7) == bytes.fromhex('488dbb10010000')

        assert label(calls[9]) == label(tables[1]['fields'][0])
        assert label(calls[11]) == label(tables[0]['fields'][0])
        outer = label(tables[1]['fields'][1])
        assert 'MapResponseFuture' in outer and '2Ok17' in label(calls[4])
        method['outer_jump'] = edge(0x2cf1200, 0x2cf1200, b'\xe9', 0x2b730f0)
        method['helpers'] = [
            save(funcs, label(calls[9]), 0x2dfd210), save(funcs, outer, 0x2b730f0),
            save(funcs, label(calls[11]), 0x2e04bc0), save(funcs, pollname, POLL)]
        assert [h['source_length'] for h in method['helpers']] == [142, 611, 1018, 2995]
        assert all(h.get('relocation_qualified') for h in method['helpers'][:2])
        assert all(h.get('extent_mismatch') for h in method['helpers'][2:])
        _, raw, rel = text(*funcs[label(calls[4])])
        assert not rel and len(raw) == frames[0x2e06920]['end']-0x2e06920 == 66
        assert raw == read(0x2e06920, 66, '.text')
        method['ok_hex'] = raw.hex()

        variants = {}
        for case in ('local', 'reversed'):
            f = load(stack, base/case)
            alt = [save(f, symbol(f, TAGS[a]), a) for a in (BOX, CLONE, DROP, ROUTE)]
            assert [r['source_length'] for r in alt] == (
                [127, 172, 78, 78] if case == 'local' else [127, 177, 84, 84])
            assert all(r.get('relocation_qualified') or r.get('extent_mismatch') for r in alt)
            variants[case] = alt
        for case, sizes in [('bare', (348, 744, 24)), ('small', (357, 744, 32)),
                            ('neighbor', (357, 1768, 32))]:
            f = load(stack, base/case)
            name, = [k for k in f if 'MapFuture' in k and '4call17' in k]
            alt = save(f, name, CALL)
            assert alt['extent_mismatch']
            alt['tables'] = [table(f[name][0], r['symbol'], 32) for r in alt['relocations']
                             if r['kind'] == 2 and 'data.rel.ro' in r['symbol']]
            assert (alt['source_length'], *(t['size'] for t in alt['tables'])) == sizes
            variants[case] = [alt]
    return bytes(blob), dict(target_sha256=SHA, records=[rows[BOX], rows[CLONE], method, rows[DROP], rows[ROUTE]],
                             shared=rows[SHARED], service_table=vt,
                             state_helpers=helpers, variants=variants)


if __name__ == '__main__':
    blob, doc = build('a')
    assert (blob, doc) == build('b')
    print('Linux x86-64 #115', SHA, 'two builds', digest(blob))
    print('VA, compiled, target, raw equal, fixed equal, fixed total, prior raw')
    for r in doc['records'] + [doc['shared']] + doc['state_helpers'] + doc['records'][2]['helpers']:
        print(hex(r['start']), r['source_length'], r['end']-r['start'], r.get('raw_equal_bytes'),
              r.get('equal_non_relocation_bytes'), r.get('non_relocation_bytes'), r.get('prior', {}).get('raw_equal_bytes'))
    for case, rows in doc['variants'].items():
        print(case, [r['source_length'] for r in rows])
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and data == (HERE/name).read_bytes()
