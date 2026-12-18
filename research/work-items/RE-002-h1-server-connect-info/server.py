"""Compare the Axum service variants, following Hyper's actual references."""
from collections import defaultdict
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import ELFFile, SHA, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
RECV = 0x2a6b880
CALL = 0x2e2fba0
INSERT = 0x29f6a60
TABLE = 0x6453c10
PREFIX = 'hl_i3929_h2_bin-68f418aef5780dfb.'


def direct(site, addr):
    raw = read(site, 5, '.text')
    assert raw == b'\xe8' + struct.pack('<i', addr-site-5)
    return dict(site=hex(site), to=hex(addr), code=raw.hex())


def paths():
    calls = []
    for start, sites in [(0x2a66330, [0x2a6658b]), (0x2b018e0, [0x2b033cd, 0x2b03f71])]:
        for pc in sites:
            assert start <= pc < frames[start]['end']-4
            calls.append(dict(direct(pc, RECV), caller=frames[start]))
    assert frames[CALL]['end'] == CALL+878
    assert frames[INSERT]['end'] == INSERT+436
    calls += [direct(0x2a68944, CALL), direct(0x2a6bae1, CALL), direct(0x2e2fbca, INSERT)]
    evidence = {}
    for addr, raw in [(0x2e2fbb7, '488d96a0000000498db7d0000000'),
                      (0x29f6a6b, '4989d6'), (0x29f6aac, 'bf20000000'),
                      (0x29f6ac0, 'f3410f6f06410f104e100f114810f30f7f00'),
                      (0x29f6ad2, '488d3577b5a5fd')]:
        assert read(addr, len(raw)//2, '.text').hex() == raw
        evidence[hex(addr)] = raw
    assert 0x29f6ad9+struct.unpack('<i', read(0x29f6ad5, 4))[0] == 0x452050
    return dict(calls=calls, instructions=evidence, extension_key=read(0x452050, 16).hex())


def build(copy, units=None):
    root = Path('work', 'i14ax-'+copy, 'release/deps')
    with ExitStack() as stack:
        funcs = defaultdict(list)
        data = {}
        prefix = {None: PREFIX, 2: 'hl_i3929_h2_bin-3af6f2b15e0cc142.',
                  6: 'hl_i3929_h2_bin-b24111f82a893c6b.'}[units]
        for path in sorted(root.glob(prefix+'*.rcgu.o')):
            if not path.name[len(prefix):].startswith(('hl_i3929_h2_lib-', 'hyper.hyper.',
                                                       'axum-', 'hyper-', 'axum.axum.', 'http-')):
                continue
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size']:
                    continue
                if sym['st_info']['type'] == 'STT_FUNC':
                    funcs[sym.name].append((obj, sym))
                else:
                    data[sym.name] = (obj, sym)
        (el, s), = [p for name, ps in funcs.items() if '8recv_msg17h' in name
                    and 'dispatch..Server' in name for p in ps]
        if units == 2:
            _, caller, refs = text(el, s)
            assert len(caller) == 1068
            call, = [r for r in refs if r['offset'] == 610]
            assert 'HttpService' in call['symbol']
            (service, fn), = funcs[call['symbol'].removeprefix('.text.')]
            code, row = inspect(service, fn, CALL)
            assert row['relocation_qualified']
            children = {}
            for edge in row['relocations']:
                a = int(edge['destination'], 16)
                if edge['kind'] != 4 or a not in frames or a in children:
                    continue
                name = edge['symbol']
                (ob, child), = [(o, f) for o, f in funcs[name.removeprefix('.text.')]
                                if not name.startswith('.text.') or o is service]
                _, report = inspect(ob, child, a)
                children[a] = dict(report, first_field=edge['offset'])
            insert = children[INSERT]
            assert insert['first_field'] == 43 and insert['relocation_qualified']
            assert 'Extensions6insert' in insert['symbol']
            key, = [r for r in insert['relocations'] if r['offset'] == 117]
            value = constant(data[key['symbol']][0], key['symbol'])
            assert len(value) == 16 and key['destination'] == '0x452050'
            key.update(object_hex=value.hex(), target_hex=read(0x452050, 16).hex())
            return code, dict(row, helpers=list(children.values()), source_offset=959,
                              source_caller_length=len(caller), source_caller_field=call)
        code, row = inspect(el, s, RECV)
        helpers = {}
        for r in row['relocations']:
            k = r['symbol']
            a = int(r['destination'], 16)
            if r['kind'] == 2:
                ob, sym = data[k]
                value = constant(ob, k)
                assert value == read(a, len(value))
                if a == TABLE:
                    assert value == bytes(40) and sym['st_value'] == 0
                    entries = list(relocations(ob, ob.get_section(sym['st_shndx']).name))
                    assert [t['offset'] for t in entries] == [0, 8, 16, 24, 32]
                    for t in entries:
                        target = slots[a+t['offset']]
                        assert t['kind'] == 1 and t['addend'] == 0 and target in frames
                        assert 'bytes5bytes' in t['symbol'] and 'static_' in t['symbol']
                        t.update(destination=hex(target), extent=frames[target]['end']-target)
                    r['entries'] = entries
                else:
                    assert a == 0x61a128 and value == b'/'
            elif r['kind'] == 4 and k != '_Unwind_Resume':
                if a in helpers:
                    assert helpers[a]['symbol'] == k.removeprefix('.text.')
                    continue
                (ob, fn), = [(o, f) for o, f in funcs[k.removeprefix('.text.')]
                             if not k.startswith('.text.') or o is el]
                _, child = inspect(ob, fn, a)
                helpers[a] = dict(child, first_field=r['offset'])
        assert len(helpers) == 7
        assert helpers[CALL]['first_field'] == 610 and 'HttpService' in helpers[CALL]['symbol']
        if units == 6:
            assert row['relocation_qualified'] and helpers[CALL]['source_length'] == 875
            assert helpers[0x2a981d0]['relocation_qualified']
        elif copy == 'plain':
            assert helpers[CALL]['source_length'] == 1308
            assert row['non_relocation_difference_offsets'] == [617]
        else:
            assert row['relocation_qualified'] and helpers[CALL]['source_length'] == 484
            assert {a for a,h in helpers.items() if h.get('relocation_qualified')} == {
                0x2aae2f0, 0x2a030a0, 0x2ab3fa0}
        return code, dict(row, helpers=list(helpers.values()), source_offset=0)


def main():
    plain, control = build('plain')
    code, record = build('a')
    assert (code, record) == build('b')
    assert [i for i,(x,y) in enumerate(zip(code, plain)) if x != y] == [617]
    assert code[614:621].hex() == '4c8bb3c0000000' and plain[617] == 0xa0
    service, call = build('a', 2)
    assert (service, call) == build('b', 2)
    other, six = build('a', 6)
    assert (other, six) == build('b', 6) and other == code
    assert 'entries' in next(r for r in six['relocations'] if r['offset'] == 223)
    record.update(six_units=six)
    for r in [control, record, *record['helpers'], call, *call['helpers']]:
        print(hex(r['start']), r['source_length'], r['end']-r['start'], len(r['relocations']),
              'raw', r.get('raw_equal_bytes'), 'fixed', r.get('equal_non_relocation_bytes'),
              'diff', r.get('non_relocation_difference_offsets', [])[:4],
              'lsda', len(r['lsda'])//2 if 'lsda' in r else None)
    doc = dict(target_sha256=SHA, records=[record, call], prior=control, references=paths())
    for name, content in [('bodies.bin', code+service), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(content)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == content


if __name__ == '__main__':
    main()
