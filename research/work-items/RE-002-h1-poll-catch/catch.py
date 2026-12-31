"""RE-002. Compare the two TLS dispatch consumers and follow the object symbols."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, READER, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
CATCH = 0x14dd2d0
KEY = {2: 'a621a2c46eee34d9', 3: '604be8d24094a0a9'}
EDGES = {33: 0x14ddb10, 97: 0x14cfa80, 332: 0x2e8a600, 374: 0x15d27d0,
         402: 0x5ce0b30, 488: 0x5cffdc0, 698: 0x5d004c0, 1002: 0x2e85fb0,
         1031: 0x5d000d0, 1176: 0x14d4f60}


def check_data(obj, edges):
    for edge in edges:
        pos = edge['offset']
        label = edge['symbol']
        dest = int(edge['destination'], 16)
        if '__CALLSITE' in label:
            site = slots[dest]
            meta = slots[site]
            assert slots[meta+64] == site
            line = 742 if pos in (454, 1051) else 738
            msg = f'event z_forks/hyper-fork/src/proto/h1/conn.rs:{line}'
            assert struct.unpack('<I', read(meta+12, 4))[0] == line
            assert read(slots[meta+16], len(msg)) == msg.encode()
            edge.update(metadata=hex(meta), event=msg)
        elif edge['kind'] == 2 and not label.startswith('.text.'):
            data = constant(obj, label)
            if pos in (1081, 1108):
                assert struct.unpack_from('<QII', data, 8) == (31, edge['line'], edge['column'])
                assert (edge['line'], edge['column']) == (742 if pos == 1081 else 738, 17)
                continue
            assert data and data == read(dest, len(data))
            edge['data_hex'] = data.hex()
            if pos in (635, 921):
                assert dest == 0x63fa5a0 and len(data) == 32
                method, = relocations(obj, label)
                assert method['offset'] == 24 and method['kind'] == 1
                assert slots[dest+24] == 0x5d00090 and slots[dest+24] in frames
                edge.update(method=method['symbol'], method_va=hex(slots[dest+24]))


def build(folder, units, positive):
    prefix = 'hl_hf_probe-'+KEY[units]+'.'
    root = Path('work', folder, 'release/deps')
    with ExitStack() as stack:
        funcs = defaultdict(list)
        count = 0
        for path in sorted(root.glob(prefix+'*.rcgu.o')):
            part = path.name[len(prefix):]
            if part.startswith('hl_hf_probe.'):
                count += 1
            elif not positive or not part.startswith(('hyper.hyper.', 'tracing-', 'tracing_core-', 'tokio-')):
                continue
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((obj, s))
        assert count == units
        catches = [v for name, vs in funcs.items() if '10poll_catch17h' in name for v in vs]
        if not catches:
            return None
        (obj, sym), = catches
        code, record = inspect(obj, sym, CATCH)
        assert len(code) == 1194 and len(record['relocations']) == 34
        assert record['relocation_qualified'] == positive
        if positive:
            check_data(obj, record['relocations'])
            callers = []
            for name, pairs in funcs.items():
                if 'futures_util..future..future..map..Map' not in name or '4poll17h' not in name:
                    continue
                for el, fn in pairs:
                    if any(r['symbol'] == sym.name for r in text(el, fn)[2]):
                        callers.append(inspect(el, fn, 0x15cf070))
            caller_body, caller = callers[0]
            assert len(callers) == 1 and caller['relocation_qualified']
            call, = [r for r in caller['relocations'] if r['symbol'] == sym.name]
            assert call['offset'] == 0x211 and call['destination'] == hex(CATCH)
            assert caller_body[0x20b:0x211].hex() == 'b901000000e8'
            assert read(0x15cf280, 5, '.text').hex() == 'e84be0f0ff'
            record['caller'] = caller
            (ro, rs), = [v for name, vs in funcs.items() if '14poll_read_body17h' in name for v in vs]
            reader, other = inspect(ro, rs, READER)
            assert reader == (HERE.parent/'RE-002-h1-reader-import/reader.bin').read_bytes()
            assert other['relocation_qualified']
            record['reader_sha256'] = digest(reader)
        helpers = []
        for edge in record['relocations']:
            i = edge['offset']
            if i not in EDGES or (not positive and i != 1176):
                continue
            name = edge['symbol']
            a = EDGES[i]
            assert int(edge.get('relative', edge['destination']), 16) == a
            (elf, child), = [(el, ch) for el, ch in funcs[name.removeprefix('.text.')]
                             if not name.startswith('.text.') or el is obj]
            if i in (488, 698):
                _, body, fields = text(elf, child)
                tls = [(r['offset'], r['kind']) for r in fields if r['kind'] not in (2, 4, 9)]
                assert tls == ([(44, 22)] if i == 488 else [(34, 19)])
                end = frames[a]['end']
                target = read(a, end-a, '.text')
                row = dict(start=a, end=end, frame=frames[a], symbol=name, source_length=len(body),
                           target_body_sha256=digest(target), source_body_sha256=digest(body),
                           relocations=fields, tls_unresolved=True, extent_mismatch=len(body) != len(target))
                if len(body) == len(target):
                    diff = [j for j, (x, y) in enumerate(zip(body, target)) if x != y]
                    row.update(raw_difference_offsets=diff, raw_equal_bytes=len(body)-len(diff))
            else:
                _, row = inspect(elf, child, a)
            if row.get('extent_mismatch') and 'tls_unresolved' not in row:
                row['field_count'] = len(row.pop('relocations'))
            if i == 1176:
                assert 'drop_in_place$LT$std..io..error..Error$GT$' in name
                if positive:
                    ref, = [r for r in other['relocations'] if r['offset'] == 1960]
                    assert ref['symbol'] == name and ref['destination'] == hex(a)
                    assert row['relocation_qualified']
                else:
                    assert row['source_length'] == 173
            helpers.append(dict(row, field=i))
        assert len(helpers) == (len(EDGES) if positive else 1)
        return code, dict(record, source_offset=0, helpers=helpers, units=units)


def main():
    good, bad = [], []
    for copy in 'ab':
        good.append(build('i13io-'+copy, 2, True))
        bad.append(build('i12orig-'+copy, 3, False))
        assert build('i13io-'+copy, 3, False) is None
    assert build('i13orig-a', 2, False) is None
    assert good[0] == good[1] and bad[0] == bad[1]
    code, record = good[0]
    prior, control = bad[0]
    assert [h['field'] for h in record['helpers'] if h.get('relocation_qualified')] == [332, 1002, 1031, 1176]
    assert control['non_relocation_difference_offsets'] == [1171]
    assert code[1170:1176].hex() == '488b7c2408e8' and prior[1171] == 0x8d
    assert code[:1171]+code[1172:] == prior[:1171]+prior[1172:]
    for row in (control, record):
        for r in [row, *row['helpers']] + ([row['caller']] if 'caller' in row else []):
            print(row['units'], hex(r['start']), r['source_length'], r['end']-r['start'],
                  'raw', r.get('raw_equal_bytes'), 'fixed', r.get('equal_non_relocation_bytes'),
                  'diff', r.get('non_relocation_difference_offsets', [])[:5],
                  'LSDA', len(r['lsda'])//2 if 'lsda' in r else 'unchecked')
    doc = dict(target_sha256=SHA, records=[record], control=control,
               no_standalone_poll_catch=['i13orig-a/2', 'i13io-a/3', 'i13io-b/3'])
    for path, data in [('catch.bin', code), ('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/path).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/path).read_bytes() == data


if __name__ == '__main__':
    main()
