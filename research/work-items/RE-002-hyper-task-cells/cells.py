"""Replay complete Hyper task drops and bind their scheduler handles on #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, digest, frames, inspect, read, slots, text
sys.path.insert(0, 'research/work-items/RE-002-tls-shutdown-conversion')
from replay import controls

HERE = Path(__file__).resolve().parent
OLD = Path('research/work-items/RE-002-i3929-harness-same-extent-wave2')
POOL, CONN, MULTI, CURRENT = 0x15de9c0, 0x15dfe00, 0x15e4920, 0x15e4a80
TAGS = {POOL: 541, CONN: 801, MULTI: 903, CURRENT: 897}
TABLES = {MULTI: 0x64024c0, CURRENT: 0x6402ce0}


def prior(a, target):
    prev, = [r for r in json.loads((OLD/'census.json').read_bytes())['records'] if r['start'] == a]
    i = prev['source_offset']
    old = (OLD/'bodies.bin').read_bytes()[i:i+len(target)]
    assert digest(old) == prev['source_body_sha256'] and digest(target) == prev['target_body_sha256']
    result = compare(old, target, prev['relocations'])
    assert result['raw_equal_bytes'] == prev['raw_equal_bytes'] and not result['relocation_qualified']
    return result


def collect(stack, root):
    defs, stubs = {}, {}
    for path in sorted(root.glob('hl_tcell_bin.*rcgu.o')):
        if 'hl_tcell_bin.hl_tcell_bin.' not in path.name and 'tokio-' not in path.name:
            continue
        elf = ELFFile(stack.enter_context(path.open('rb')))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                continue
            defs.setdefault(s.name, []).append((elf, s))
            if 'raw7dealloc' in s.name and s['st_size'] == 5:
                _, code, (ref,) = text(elf, s)
                assert code == b'\xe9' + bytes(4) and ref['offset'] == 1 and ref['kind'] == 4
                stubs[ref['symbol'].removeprefix('.text.')] = dict(symbol=s.name, code=code.hex(), relocation=ref)
    return defs, stubs


def select(defs, tag, length):
    item, = [(elf, s) for name, pairs in defs.items()
             if name.startswith(f'_ZN4core3ptr{tag}drop_in_place')
             for elf, s in pairs if s['st_size'] == length]
    return item


def build(pass_id):
    records, helpers, blob = [], {}, bytearray()
    with ExitStack() as stack:
        defs, stubs = collect(stack, Path('work/hyper-cells-115')/pass_id)
        control, _ = collect(stack, Path('work/hyper-cells-115')/pass_id/'control')
        for a, tag in TAGS.items():
            n = frames[a]['end'] - a
            elf, s = select(defs, tag, n)
            assert 'hyper_tls' in s.name and 'futures_util' in s.name
            body, row = inspect(elf, s, a)
            assert row['relocation_qualified']
            target = read(a, n, '.text')
            row.update(source_offset=len(blob), controls=controls(row, body), prior=prior(a, target))
            blob.extend(body)
            wrong = 2067 if n == 144 else (2169 if a == MULTI else 2163)
            other, neg = inspect(*select(defs, wrong, n), a)
            assert not neg['relocation_qualified']
            row['same_extent_control'] = dict(neg, source_offset=len(blob))
            blob.extend(other)
            # Keep all exact instantiations from the 16-CGU control.
            variants = []
            for name in sorted(control):
                if name.split('17h')[0] != s.name.split('17h')[0]:
                    continue
                for ctrl, sym in control[name]:
                    raw, alt = inspect(ctrl, sym, a)
                    assert alt['extent_mismatch']
                    variants.append(dict(alt, source_offset=len(blob)))
                    blob.extend(raw)
            assert variants
            row['sixteen_cgu'] = variants
            refs = {r['offset']:r for r in row['relocations']}
            if a in TABLES:
                assert n == 352 and 'boxed..Box$LT$tokio..runtime..task..core..Cell' in s.name
                assert ('multi_thread' if a == MULTI else 'current_thread') in s.name
                row['dealloc_stub'] = stubs[s.name]
                assert slots[TABLES[a]] == a
                row['vtable_slot'] = TABLES[a]
                dest = 0x5ce8da0 if a == MULTI else 0x5ce86d0
                assert int(refs[27]['relative'], 16) == dest
                assert refs[255]['symbol'].removeprefix('.text.') == records[1]['symbol']
                assert int(refs[255]['destination'], 16) == CONN
                assert refs[54]['symbol'] == records[1]['relocations'][0]['symbol']
            else:
                assert n == 144 and 'CoreStage' in s.name
                sites = [0x15e37b1, 0x15e47c1] if a == POOL else [MULTI+254, CURRENT+254]
                row['callers'] = []
                for site in sites:
                    op = read(site, 5, '.text')
                    assert op[0] == 232 and site+5+struct.unpack('<i', op[1:])[0] == a
                    row['callers'].append(dict(site=site, instruction=op.hex()))
            for r in refs.values():
                name = r['symbol'].removeprefix('.text.')
                dest = int(r.get('relative', r['destination']), 16)
                if name == '_rjem_sdallocx':
                    assert dest == 0x635de30
                elif name == '_Unwind_Resume':
                    assert dest == 0x63f0a50
                elif 'panic_in_cleanup' in name:
                    assert dest == 0x1680cab
                elif dest not in TAGS and name not in helpers:
                    pair, = defs[name]
                    code, helper = inspect(*pair, dest)
                    helpers[name] = dict(helper, source_offset=len(blob))
                    blob.extend(code)
                elif name in helpers:
                    assert helpers[name]['start'] == dest
            records.append(row)
        matched = {h['start'] for h in helpers.values() if h.get('relocation_qualified')}
        assert matched == {0x5ce8da0, 0x5ce86d0, 0x5ce8580, 0x15ded90, 0x15e7650}
        assert {(h['start'], h['source_length']) for h in helpers.values() if h.get('extent_mismatch')} == {
            (0x15db000, 805), (0x15d9d30, 250)}
        assert len(helpers) == 7
        for r, other in zip(records[2:], reversed(records[2:])):
            assert r['source_body_sha256'] == other['source_body_sha256']
            assert r['relocations'][0]['relative'] != other['relocations'][0]['relative']
            assert r['relocations'][0]['symbol'] != other['relocations'][0]['symbol']
    return bytes(blob), dict(target_sha256=SHA, records=records, helpers=list(helpers.values()))


if __name__ == '__main__':
    blob, result = build('a')
    assert (blob, result) == build('b')
    print('Linux x86-64 #115', SHA, 'two builds', digest(blob))
    print('VA, source, target, raw, fixed equal, fixed, qualified, previous raw')
    for r in result['records'] + result['helpers']:
        print(hex(r['start']), r['source_length'], r['end']-r['start'], r.get('raw_equal_bytes'),
              r.get('equal_non_relocation_bytes'), r.get('non_relocation_bytes'),
              r.get('relocation_qualified'), r.get('prior', {}).get('raw_equal_bytes'))
    for r in result['records']:
        print(hex(r['start']), '16 CGUs', [x['source_length'] for x in r['sixteen_cgu']])
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and data == (HERE/name).read_bytes()
