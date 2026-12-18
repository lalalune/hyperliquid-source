"""Follow the P-256 provider's object relocations, retaining distinct target VAs."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys
import tomllib

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-revm-joint-config')
from joint import DIS, SHA, digest, frames, gather, inspect, msm, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
BUILD = Path('work/i25edges')
ROOT = 0x5c1eae0
DEBUG = 0x5c0bca0
EXTERNAL = {0x1680c30: 'unwrap_failed', 0x1681de0: 'panic_const', 0x5bb11c0: 'assert_failed',
            0x635de30: '_rjem_sdallocx', 0x63f0a50: '_Unwind_Resume', 0x5c39290: 'core..fmt..Debug'}


def packages(lock):
    items = tomllib.loads(lock.read_text())['package']
    return sorted(items, key=lambda x: (x['name'], x['version']))


def locate(objects, owner, name):
    sec = owner.get_section_by_name(name)
    if sec is not None:
        return owner, sec, sec.data()
    for pool in [[owner], objects]:
        found = [(o, s) for o in pool for s in o.get_section_by_name('.symtab').get_symbol_by_name(name) or []
                 if isinstance(s['st_shndx'], int)]
        if found:
            (o, sym), = found
            sec = o.get_section(sym['st_shndx'])
            size = sym['st_size']
            if not size:
                assert sec.name.startswith('.rodata.cst')
                size = sec['sh_entsize']
            i = sym['st_value']
            raw = sec.data()[i:i+size]
            assert size and len(raw) == size
            return o, sec, raw
    raise ValueError(name)


def data(objects, owner, f):
    obj, sec, raw = locate(objects, owner, f['symbol'])
    addr = int(f['destination'], 16)
    refs = list(relocations(obj, sec.name)) if obj.get_section_by_name('.rela'+sec.name) else []
    assert 0 <= f['addend']+4 < len(raw)
    if addr == 0x942590:
        assert len(raw) == 4*len(refs) and raw == bytes(len(raw))
        starts = {i.address for i in DIS.disasm(read(DEBUG, 408, '.text'), DEBUG)}
        for i, r in enumerate(refs):
            assert r['offset'] == 4*i and r['kind'] == 2
            assert r['symbol'] == '.text.'+f['symbol'].removeprefix('.rodata.')
            word, = struct.unpack('<i', read(addr+4*i, 4, '.rodata'))
            expected = DEBUG+r['addend']-4*i
            assert addr+word == expected and expected in starts
            assert addr+(word ^ 1) != expected
            r.update(word=word, target=hex(expected))
        return dict(switch=refs)
    if not refs:
        assert raw and raw == read(addr, len(raw), '.rodata')
        return dict(literal=raw.hex())
    ref, = refs
    assert ref['kind'] == 1 and ref['addend'] >= 0, (hex(addr), ref)
    if addr == 0x64c0200:
        assert ref['addend'] == 0
        assert ref['offset'] == 24 and slots[addr+24] == DEBUG
        assert raw == read(addr, 32, '.data.rel.ro') == struct.pack('<QQQQ', 0, 56, 8, 0)
        assert 'sec1..error..Error' in ref['symbol']
        return dict(header=raw.hex(), method=ref['symbol'], callee=hex(DEBUG))
    assert ref['offset'] == 0 and len(raw) == 24
    suffix, line, column = {
        0x64c0220: ('sec1', 193, 37), 0x64c0490: ('subtle', 701, 9),
        0x64c0d30: ('subtle', 701, 9), 0x64c09d0: ('subtle', 541, 1),
        0x64c0b68: ('subtle', 541, 1)
    }[addr]
    part = 'src/point.rs' if suffix == 'sec1' else 'src/lib.rs'
    _, _, path = locate(objects, obj, ref['symbol'])
    n, l, c = struct.unpack('<QII', read(addr+8, 16, '.data.rel.ro'))
    path = path[ref['addend']:].split(b'\0', 1)[0]
    assert raw == struct.pack('<QQII', 0, len(path), line, column) and (l, c) == (line, column)
    assert path.endswith(('/'+suffix+('-0.7.3/' if suffix == 'sec1' else '-2.6.1/')+part).encode())
    assert read(slots[addr], n).endswith(('z_vendor/'+suffix+'/'+part).encode())
    return dict(suffix=suffix+'/'+part, line=line, column=column, target_path=hex(slots[addr]))


def run(tag, copy):
    folder = BUILD/(tag+copy)
    events = list(map(json.loads, (folder/'build.json').read_text().splitlines()))
    exe, = [r for r in events if r.get('executable') and r['target']['name'] == 'revm_dispatch41']
    assert not exe['fresh']
    features = {r['target']['name']: r['features'] for r in events if 'features' in r}
    selected = {k: features[k] for k in ('p256', 'ecdsa', 'primeorder', 'subtle', 'crypto_bigint', 'sec1')}
    assert selected['subtle'] == (['core_hint_black_box', 'i128'] if tag == 'hint-17' else ['i128'])
    with ExitStack() as stack:
        objects, funcs = gather(folder, stack, int(tag.split('-')[1]))
        prefix, = {p.name.split('.')[0] for p in folder.glob('*.o')}
        for lib in ('p256', 'crypto_bigint'):
            paths = sorted(folder.glob(prefix+'.'+lib+'-*.o'))
            assert paths
            for path in paths:
                obj = ELFFile(stack.enter_context(path.open('rb')))
                objects.append(obj)
                for s in obj.get_section_by_name('.symtab').iter_symbols():
                    if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                        assert s.name not in funcs or s['st_info']['bind'] == 'STB_LOCAL'
                        funcs[s.name] = (obj, s)
        provider, = [e for e in msm.table(objects[:int(tag.split('-')[1])], funcs) if e['offset'] == 96]
        assert slots[msm.VT+96] == 0x5bed640
        raw, wrapper = inspect(*funcs[provider['comparison']['symbol']], 0x5bed640)
        assert wrapper.get('relocation_qualified')
        root, = [r for r in wrapper['relocations'] if r['offset'] == 11]
        assert root['destination'] == '0x64ec320' and slots[0x64ec320] == ROOT
        todo = [(ROOT, root['symbol'])]
        rows, blob = {}, bytearray()
        aliases = defaultdict(set)
        external = set()
        while todo:
            a, key = todo.pop()
            if a in rows:
                assert rows[a]['symbol'] == key
                continue
            obj, sym = funcs[key]
            if not text(obj, sym)[2]:
                sec, body, fields = text(obj, sym)
                row = msm.measure(obj, sym, a)
                assert not fields and row['raw_equal']
                assert body != read(a+1, len(body)) and body != bytes([body[0]^1])+body[1:]
                frame = frames[a]
                assert frame['lsda'] is None
                ref, = [r for r in relocations(obj, '.eh_frame') if r['symbol'] == sec]
                i = ref['offset']
                eh = obj.get_section_by_name('.eh_frame').data()
                assert struct.unpack_from('<IB', eh, i+4) == (len(body), 0)
                cfi = eh[i+9:i-4+struct.unpack_from('<I', eh, i-8)[0]]
                pointer = frame['fde']
                raw = read(pointer, 4+int.from_bytes(read(pointer, 4), 'little'), '.eh_frame')
                assert raw[16] == 0 and cfi.rstrip(bytes(1)) == raw[17:].rstrip(bytes(1))
                row.update(frame=frame, object_cfi=cfi.hex(), target_cfi=raw[17:].hex(), lsda='')
            else:
                body, row = inspect(obj, sym, a)
            row['source_offset'] = len(blob)
            blob.extend(body)
            rows[a] = row
            if not row.get('relocation_qualified'):
                assert row['extent_mismatch']
                continue
            for f in row['relocations']:
                name = f['symbol'].removeprefix('.text.')
                dest = int(f.get('relative', f['destination']), 16)
                if f['kind'] == 2:
                    if a == DEBUG and f['offset'] in (189, 248, 318, 363, 386):
                        f['unchecked_debug_data'] = True
                        continue
                    detail = data(objects, obj, f)
                    f['data'] = detail
                    source = locate(objects, obj, f['symbol'])[0]
                    f['data_object'] = objects.index(source)
                    aliases[(objects.index(source), f['symbol'])].add(dest)
                    if 'callee' in detail:
                        todo.append((DEBUG, detail['method']))
                elif dest in EXTERNAL:
                    assert EXTERNAL[dest] in name
                    external.add(dest)
                    f['external'] = True
                else:
                    assert dest in frames and name in funcs
                    if f['symbol'].startswith('.text.'):
                        assert funcs[name][0] is obj
                    if f['kind'] == 9:
                        assert slots[int(f['destination'], 16)] == dest
                    todo.append((dest, name))
        split = sorted([sorted(map(hex, v)) for v in aliases.values() if len(v) > 1])
        misses = {hex(a): r['source_length'] for a, r in rows.items() if not r.get('relocation_qualified')}
        if tag == 'hint-17':
            assert misses == {hex(ROOT): 716}
        elif tag == 'base-13':
            assert misses == {'0x5c168b0': 506, '0x5c386f0': 2548, '0x5c3be70': 1145}
        else:
            assert not misses and len(rows) == 20 and external == EXTERNAL.keys()
        return dict(records=list(rows.values()), features=selected, provider=wrapper,
                    external=sorted(map(hex, external)), split_targets=split, misses=misses), bytes(blob)


def main():
    assert sys.argv[1:] in ([], ['--write'])
    baseline = packages(HERE.parent/'RE-002-revm-41-dispatch/probe.lock')
    lib, = [p for p in baseline if p['name'] == 'hl_i3929_ra_lib']
    lib['dependencies'].append('subtle')
    lock = BUILD/'Cargo.lock'
    assert packages(lock) == baseline
    print('Linux x86-64 node #115', SHA)
    print('Cargo.lock', digest(lock.read_bytes()))
    results, files = {}, {}
    for tag in ('base-17', 'base-14', 'base-13', 'hint-17'):
        report, blob = run(tag, 'a')
        assert (report, blob) == run(tag, 'b')
        results[tag] = report
        files[tag+'.bin'] = blob
        good = [r for r in report['records'] if r.get('relocation_qualified')]
        refs = [f for r in good for f in r['relocations']]
        print(tag, 'twice', len(good), '/', len(report['records']),
              'raw', sum(r['raw_equal_bytes'] for r in good), '/', sum(r['source_length'] for r in good),
              'fixed', sum(r['non_relocation_bytes'] for r in good), 'fields', len(refs),
              'data', sum('data' in f for f in refs), 'debug data open', sum('unchecked_debug_data' in f for f in refs),
              'external', sum('external' in f for f in refs), 'split', report['split_targets'], 'misses', report['misses'])
        if tag == 'base-17':
            for r in sorted(good, key=lambda r: r['start']):
                print(hex(r['start']), hex(r['end']), 'raw', r['raw_equal_bytes'], '/', r['source_length'],
                      'fixed', r['non_relocation_bytes'], 'fields', len(r['relocations']),
                      'LSDA', len(r['lsda'])//2 if 'lsda' in r else 'unchecked')
    assert results['base-17']['split_targets'] == []
    assert results['base-14']['split_targets'] == [['0x64c0490', '0x64c0d30'], ['0x9426f1', '0x943e2b']]
    assert files['base-14.bin'] == files['base-17.bin']
    for t, report in results.items():
        features = dict(report['features'])
        if t == 'hint-17':
            features['subtle'] = ['i128']
        assert features == results['base-17']['features']
    doc = dict(target_sha256=SHA, lock_sha256=digest(lock.read_bytes()), builds=results)
    files['records.json'] = (json.dumps(doc, separators=(',', ':'))+'\n').encode()
    for name, body in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(body)
        assert (HERE/name).read_bytes() == body


if __name__ == '__main__':
    main()
