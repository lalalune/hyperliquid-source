"""RE-002 #3929. Follow the actual recv_msg unwind call and the two error tables."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import ELFFile, SHA, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
RECV, DROP = 0x16cae70, 0x16ce080
PREFIX = 'hl_hf_probe-b9248e10f7b2262d.'
TABLE, DISPLAY = 0x640a088, 0x640a068


def resolve(funcs, obj, label):
    (el, sym), = [(el, s) for el, s in funcs[label.removeprefix('.text.')]
                  if not label.startswith('.text.') or el is obj]
    return el, sym


def check_tables(obj, funcs, drop_label, display_label):
    (owner, adapter), = [p for k, ps in funcs.items() if '9box_error17h' in k for p in ps]
    assert owner is obj
    fields = text(owner, adapter)[2]
    table, = [r['symbol'] for r in fields if r['kind'] == 2]
    assert {a for a, v in slots.items() if v == DROP} == {DISPLAY, TABLE}
    assert slots[TABLE+40] == DISPLAY
    methods = []
    for addr, label, n in [(TABLE, table, 88), (DISPLAY, slots_label(table, obj), 32)]:
        data = constant(obj, label)
        assert len(data) == n and data == read(addr, n)
        assert struct.unpack_from('<QQ', data, 8) == (8, 8)
        refs = list(relocations(obj, label))
        assert [r['offset'] for r in refs] == [0, *range(24, n, 8)]
        assert refs[0]['symbol'] == drop_label
        assert refs[2 if addr == TABLE else 1]['symbol'] == display_label
        for r in refs:
            pos = r['offset']
            assert r['kind'] == 1 and r['addend'] == 0
            a = slots[addr+pos]
            r.update(table=hex(addr), destination=hex(a))
            if addr == TABLE and pos not in (0, 40):
                el, s = resolve(funcs, obj, r['symbol'])
                sec, body, rel = text(el, s)
                if rel:
                    _, row = inspect(el, s, a)
                    assert row['relocation_qualified']
                    if pos in (56, 64):
                        field, = row['relocations']
                        value = constant(el, field['symbol'])
                        target = read(int(field['destination'], 16), len(value))
                        assert len(value) == (16 if pos == 56 else 40) and (value == target) == (pos == 64)
                        field.update(object_hex=value.hex(), target_hex=target.hex())
                else:
                    assert len(body) == frames[a]['end']-a and body == read(a, len(body), '.text')
                    assert frames[a]['lsda'] is None
                    row = dict(raw_hex=body.hex(), frame=frames[a], start=a)
                r['method'] = row
            methods.append(r)
    return dict(adapter=adapter.name, adapter_fields=fields, entries=methods)


def slots_label(table, obj):
    return next(r['symbol'] for r in relocations(obj, table) if r['offset'] == 40)


def data(obj, objects, edges):
    for r in edges:
        pos = r['offset']
        dest = int(r['destination'], 16)
        name = r['symbol']
        if pos in (1076, 1338):
            site = slots[dest]
            meta = slots[site]
            msg = b'event z_forks/hyper-fork/src/proto/h1/dispatch.rs:619'
            assert '__CALLSITE' in name and slots[meta+64] == site
            assert read(slots[meta+16], len(msg)) == msg
            r.update(metadata=hex(meta), event=msg.decode())
        if r['kind'] != 2:
            continue
        source = obj
        if pos in (1450, 1457):
            source, = [o for o in objects if any(s['st_size'] for s in
                       o.get_section_by_name('.symtab').get_symbol_by_name(name) or [])]
        value = constant(source, name)
        if pos in (1457, 1487):
            n, line, col = struct.unpack('<QII', read(dest+8, 16))
            path = read(slots[dest], n)
            assert struct.unpack_from('<II', value, 16) == (line, col)
            assert path.endswith(b'want/src/lib.rs' if pos == 1457 else b'hyper-fork/src/proto/h1/dispatch.rs')
            r.update(line=line, column=col, path=path.decode())
        else:
            assert value and value == read(dest, len(value))
            r['data_hex'] = value.hex()
            if pos == 1252:
                ref, = relocations(obj, name)
                assert ref['offset'] == 24 and slots[dest+24] == 0x5d00090
                r.update(method=ref['symbol'], method_va=hex(slots[dest+24]))


def build(variant, copy):
    root = Path('work', f'i14{variant}-{copy}', 'release/deps')
    good = variant == 'adapter'
    with ExitStack() as stack:
        funcs = defaultdict(list)
        objects = []
        for path in sorted(root.glob(PREFIX+'*.rcgu.o')):
            if not path.name[len(PREFIX):].startswith(('hl_hf_probe-', 'hyper.hyper.', 'want-')):
                continue
            elf = ELFFile(stack.enter_context(path.open('rb')))
            objects.append(elf)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((elf, s))
        (obj, sym), = [p for k, ps in funcs.items() if 'dispatch..Client' in k
                       and '8recv_msg17h' in k for p in ps]
        body, row = inspect(obj, sym, RECV)
        assert row['relocation_qualified'] == good and len(row['relocations']) == 54
        edges = {r['offset']: r for r in row['relocations']}
        helpers = {}
        for pos, edge in edges.items():
            a = int(edge['destination'], 16)
            if edge['kind'] != 4 or a == 0x5d004c0 or a not in frames or (not good and pos != 1641):
                continue
            label = edge['symbol']
            if a in helpers:
                assert label.removeprefix('.text.') == helpers[a]['symbol']
                continue
            el, child = resolve(funcs, obj, label)
            _, result = inspect(el, child, a)
            helpers[a] = dict(result, first_field=pos)
        assert edges[1641]['destination'] == hex(DROP)
        drop = helpers[DROP]
        assert 'drop_in_place$LT$hyper..error..Error$GT$17h' in drop['symbol']
        assert drop['source_length'] == 179 and drop['relocation_qualified'] == good
        if good:
            assert len(helpers) == 14
            assert {a for a,h in helpers.items() if not h.get('relocation_qualified')} == {
                0x16cce60, 0x16ce360, 0x16d3680}
            data(obj, objects, edges.values())
            row['tables'] = check_tables(obj, funcs, edges[1641]['symbol'], edges[1200]['symbol'])
            (el, caller), = [p for k, ps in funcs.items() if '10poll_catch17h' in k for p in ps]
            assert el is obj
            source_calls = [r['offset'] for r in text(el, caller)[2] if r['symbol'] == '.text.'+sym.name]
            assert source_calls == [6512, 6846, 8196]
            sites = [0x16d208c, 0x16d20ca, 0x16d2613]
            for site in sites:
                assert 0x16d05d0 <= site < frames[0x16d05d0]['end']-4
                assert read(site, 5, '.text') == b'\xe8'+struct.pack('<i', RECV-site-5)
            row['caller'] = dict(frame=frames[0x16d05d0], calls=sites, symbol=caller.name,
                                 source_length=caller['st_size'], fields=source_calls)
        else:
            assert row['non_relocation_difference_offsets'] == [1636]
        return body, dict(row, helpers=list(helpers.values()), source_offset=0)


def main():
    results = {}
    for variant in ('post', 'adapter'):
        a, b = [build(variant, copy) for copy in ('a', 'b')]
        assert a == b
        results[variant] = a
        for r in [a[1], *a[1]['helpers']]:
            print(variant, hex(r['start']), r['source_length'], r['end']-r['start'],
                  'raw', r.get('raw_equal_bytes'), 'fixed', r.get('equal_non_relocation_bytes'),
                  'diff', r.get('non_relocation_difference_offsets', [])[:4])
    code, good = results['adapter']
    old, bad = results['post']
    assert old[1635:1641].hex() == '488b7c2408e8' and code[1635:1641].hex() == '488d7c2408e8'
    assert old[:1636]+old[1637:] == code[:1636]+code[1637:]
    doc = dict(target_sha256=SHA, records=[good], control=bad)
    for name, content in [('recv.bin', code), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(content)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == content


if __name__ == '__main__':
    main()
