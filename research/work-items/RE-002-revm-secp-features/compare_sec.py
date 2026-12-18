"""Follow the two secp provider edges, both vtables and selected downstream calls."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys
import tomllib

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-revm-joint-config')
from joint import (INIT, SHA, constant, descriptors, digest, frames, gather,
                   inspect, msm, read, relocations, slots)
from reader import compare

HERE = Path(__file__).resolve().parent
DEPS = Path('work/i16b/release/deps')
PAIR = Path('work/i23pair')
SEC = Path('work/i23sec')
K, R = 0x5c1e640, 0x5c1eae0


def resolve(objects, name):
    entry, = [(o, s) for o in objects
              for s in o.get_section_by_name('.symtab').get_symbol_by_name(name) or []
              if isinstance(s['st_shndx'], int)]
    return entry


def field(row, offset):
    item, = [f for f in row['relocations'] if f['offset'] == offset]
    return item


def location(raw, addr, suffix, position):
    size, line, col = struct.unpack('<QII', read(addr+8, 16, '.data.rel.ro'))
    assert read(slots[addr], size).endswith(suffix)
    assert struct.unpack_from('<II', raw, 16) == (line, col) == position
    return dict(path_suffix=suffix.decode(), line=line, column=col)


def run(mode, n, copy):
    pair = mode in ('stock', 'delta')
    parent = PAIR if pair else SEC
    folder = parent / f'{mode}-{n}{copy}'
    lock = parent / (mode+'.lock' if pair else 'asm'+mode+'.lock')
    misses = {15: set(), 16: {0x5beb600}, 17: {0x5c1b980, 0x5c1c5d0, 0x5c1d370}}[n]
    return chain(folder, lock, DEPS, mode, n, misses, 762 if n == 17 else 733)


def chain(folder, lock, deps, mode, n, misses, p256_size, child_misses=()):
    build = list(map(json.loads, (folder/'build.json').read_text().splitlines()))
    features, = [r['features'] for r in build if r.get('target', {}).get('name') == 'secp256k1']
    assert ('rand' in features) == (mode != 'delta')
    rows, blob = [], bytearray()

    def check(entry, addr, good=True):
        body, r = inspect(*entry, addr)
        assert bool(r.get('relocation_qualified')) == good, (hex(addr), len(body))
        if not good:
            assert r['extent_mismatch']
        r['source_offset'] = len(blob)
        blob.extend(body)
        rows.append(r)
        return r

    with ExitStack() as stack:
        objects, funcs = gather(folder, stack, n)
        init, = [v for k, v in funcs.items() if '16init_precompiles17h' in k]
        roots = [(INIT, init)]
        roots.extend((m['pointer'], funcs[m['symbol']]) for m in descriptors(*init)[1])
        table = msm.table(objects, funcs)
        roots.extend((e['comparison']['start'], funcs[e['comparison']['symbol']]) for e in table)
        assert len(roots) == len(set(a for a, _ in roots)) == 42
        summary = []
        for a, entry in roots:
            v = msm.measure(*entry, a)
            assert bool(v.get('relocation_qualified')) == (a not in misses), hex(a)
            summary.append([hex(a), v['source_length'], v['source_body_sha256'], a not in misses])
        for off, a, pos, got, dest in [(72, 0x5bed5e0, 23, 0x64ec318, K),
                                       (96, 0x5bed640, 11, 0x64ec320, R)]:
            assert slots[msm.VT+off] == a
            row = check(dict(roots)[a], a)
            edge = field(row, pos)
            assert edge['destination'] == hex(got) and slots[got] == dest
            assert edge['relative'] == hex(dest)
            child = funcs[edge['symbol']]
            if dest == K:
                kobj = child[0]
                k = check(child, K, mode != '9')
            else:
                robj = child[0]
                r = check(child, R, p256_size == 762)
        if p256_size == 762:
            direct = [f for f in r['relocations'] if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume']
            assert [int(f['destination'], 16) for f in direct] == [0x5c168b0, 0x5c386f0, 0x5c3be70]
            for f in direct:
                va = int(f['destination'], 16)
                check(funcs[f['symbol'].removeprefix('.text.')], va, va not in child_misses)
            c = field(r, 476)
            _, s = resolve([robj], c['symbol'])
            i = s['st_value']
            raw = robj.get_section(s['st_shndx']).data()[i:i+16]
            assert c['destination'] == '0x453dd0' and raw == read(0x453dd0, 16, '.rodata')
            c['literal'] = raw.hex()
        else:
            assert r['source_length'] == p256_size
        if mode == '9':
            assert k['source_length'] == 802
        else:
            def load(path):
                return ELFFile(stack.enter_context(path.open('rb')))
            prefix = next(folder.glob('*.o')).name.split('.')[0]
            sec = [load(p) for p in deps.glob(prefix+'.secp256k1-*.o')]
            for pos, expected in [(236, 0x64fe3f0), (251, 0x64fff48),
                                  (1070, 0x64fe3f0), (1104, 0x64fff48)]:
                assert field(k, pos)['destination'] == hex(expected)
            for pos, addr in [(1077, 0x64c1d28), (1084, 0x64c1da0), (1120, 0x64c1db8)]:
                x = field(k, pos)
                assert x['destination'] == hex(addr)
                obj, sym = resolve(sec, x['symbol'])
                data = obj.get_section(sym['st_shndx'])
                if pos == 1077:
                    assert data.data() == read(addr, 40, '.data.rel.ro')
                    refs = list(relocations(obj, data.name))
                    assert [(e['offset'], e['kind'], e['addend']) for e in refs] == [(24, 1, 0), (32, 1, 0)]
                    for e, va in zip(refs, (0x5c4e200, 0x5c4e0c0), strict=True):
                        assert slots[addr+e['offset']] == va
                        m = check(resolve(sec, e['symbol']), va, mode == 'delta')
                        if mode == 'delta' and va == 0x5c4e200:
                            assert field(m, 12)['destination'] == '0x5c4e0c0'
                        if mode != 'delta':
                            assert m['source_length'] == 188
                    x['methods'] = refs
                else:
                    x.update(location(data.data(), addr, b'secp256k1/src/context.rs',
                                      (48, 18) if pos == 1084 else (51, 39)))
            for pos, addr in [(1142, 0x9429a4), (1149, 0x64c0aa0), (1156, 0x64c0a88)]:
                x = field(k, pos)
                assert x['destination'] == hex(addr)
                val = constant(kobj, x['symbol'])
                if pos == 1156:
                    x.update(location(val, addr, b'z_forks/revm-precompile/src/secp256k1/bitcoin_secp256k1.rs', (15, 52)))
                elif pos == 1142:
                    assert val == read(addr, len(val)) == b'recovery ID is valid'
                else:
                    assert val == read(addr, 32, '.data.rel.ro')
                    e, = relocations(kobj, x['symbol'])
                    assert e['offset'] == 24 and e['kind'] == 1 and slots[addr+24] == 0x5c1efb0
                    x['method'] = e
                    check(funcs[e['symbol'].removeprefix('.text.')], 0x5c1efb0)
            def native(crate):
                path, = [Path(t['out_dir']) for t in build if 'out_dir' in t and t['package_id'].endswith('#'+crate)]
                return [load(p) for p in path.glob('*.o')]
            lib = native('secp256k1-sys@0.11.0')
            for pos, a in [(93, 0x6339d40), (344, 0x6339e90), (560, 0x6339b60)]:
                x = field(k, pos)
                assert x['relative'] == hex(a)
                check(resolve(lib, x['symbol']), a)
            if mode == 'delta':
                closure, = [v for v in rows if v['start'] == 0x5c4e0c0]
                assert [z['offset'] for z in closure['relocations']
                        if z['destination'] == '0x64fff48'] == [113, 134, 152, 180, 300]
                for pos, a in [(44, 0x63399c0), (124, 0x6339a10), (140, 0x6339ad0)]:
                    x = field(closure, pos)
                    assert x['relative'] == hex(a)
                    check(resolve(lib, x['symbol']), a)
                sys_objects = [load(p) for p in deps.glob(prefix+'.secp256k1_sys-*.o')]
                edge = field(closure, 103)
                addr = 0x6339a50
                assert edge['relative'] == hex(addr)
                obj, sym = resolve(lib, edge['symbol'])
                negative = msm.measure(obj, sym, addr)
                assert negative['non_relocation_difference_offsets'] == [38, 74]
                negative['source_offset'] = len(blob)
                fragment = msm.text(obj, sym)[1]
                blob.extend(fragment)
                linked = load(folder/'linked')
                _, s = resolve([linked], sym.name)
                sec = linked.get_section(s['st_shndx'])
                j = s['st_value'] - sec['sh_addr']
                code = sec.data()[j:j+s['st_size']]
                assert len(code) == len(fragment) == 125
                target = read(addr, 125, '.text')
                fields = negative['relocations']
                assert [f['offset'] for f in fields] == [16, 23, 40, 76, 99]
                destinations = [0x63398c0, 0x63399c0, 0x5c4e560, 0x5c4e4e0, 0x63393a0]
                links = []
                for f, va in zip(fields, destinations, strict=True):
                    off = f['offset']
                    _, callee = resolve([linked], f['symbol'].removeprefix('.text.'))
                    assert f['addend'] == -4
                    assert s['st_value']+off+4+struct.unpack_from('<i', code, off)[0] == callee['st_value']
                    assert addr+off+4+struct.unpack_from('<i', target, off)[0] == va
                    links.append(dict(f, destination=hex(va), linked_va=hex(callee['st_value'])))
                    if f['kind'] == 42:
                        assert fragment[off-2] == 0x8b and code[off-2] == target[off-2] == 0x8d
                        check(resolve(sys_objects, f['symbol']), va)
                assert [i for i, (x, y) in enumerate(zip(code, target)) if x != y and
                        i not in range(40, 44) and i not in range(76, 80)] == []
                result = compare(code, target, fields)
                assert result['relocation_qualified']
                assert not compare(code, read(addr+1, 125), fields)['relocation_qualified']
                assert not compare(code, bytes([target[0]^1])+target[1:], fields)['relocation_qualified']
                rows.append(dict(start=addr, end=addr+125, frame=frames[addr], symbol=sym.name,
                                 source_offset=len(blob), source_length=125, relocations=links,
                                 source_body_sha256=digest(code), target_body_sha256=digest(target),
                                 linked_va=hex(s['st_value']), unlinked=negative, **result))
                blob.extend(code)
            asm = native('sha3-asm@0.1.9')
            for pos, a, size in [(938, 0x633a380, 224), (962, 0x633a460, 114)]:
                x = field(k, pos)
                assert x['relative'] == hex(a) and frames[a]['end'] == a+size
                obj, sym = resolve(asm, x['symbol'])
                sec = obj.get_section(sym['st_shndx'])
                i = sym['st_value']
                assert i == a-0x633a000 and size == sym['st_size']
                body = sec.data()[i:i+size]
                fields = [dict(z, offset=z['offset']-i) for z in relocations(obj, sec.name)
                          if i <= z['offset'] < i+size]
                assert len(fields) == int(pos == 962)
                target = read(a, size, '.text')
                if fields:
                    f, = fields
                    assert (f['offset'], f['kind'], f['symbol'], f['addend']) == (70, 4, 'KeccakF1600', -4)
                    assert a+74+struct.unpack_from('<i', target, 70)[0] == 0x633a2e0
                result = compare(body, target, fields)
                assert result['relocation_qualified']
                assert not compare(body, read(a+1, size), fields)['relocation_qualified']
                assert not compare(body, bytes([target[0]^1])+target[1:], fields)['relocation_qualified']
                rows.append(dict(start=a, end=a+size, frame=frames[a], symbol=sym.name,
                                 source_offset=len(blob), source_length=size, relocations=fields,
                                 source_body_sha256=digest(body), target_body_sha256=digest(target), **result))
                blob.extend(body)
    assert len(set(v['start'] for v in rows)) == len(rows)
    return dict(features=features, lock_sha256=digest(lock.read_bytes()), roots=summary, records=rows), bytes(blob)


def main():
    print('Linux x86-64 node #115', SHA)
    stock = (PAIR/'stock.toml').read_text()
    new = (PAIR/'precompile/Cargo.toml').read_text()
    before, block = stock.split('[dependencies.secp256k1]')
    assert new == before+'[dependencies.secp256k1]'+block.replace('    "rand",\n', '', 1)
    def packages(v):
        return [p for p in tomllib.loads((SEC/f'asm{v}.lock').read_text())['package'] if p['name'] != 'keccak-asm']
    assert packages(6) == packages(9)
    results, files = {}, {}
    for mode in ['delta', 'stock', '6', '9']:
        for units in [17, 15, 16]:
            tag = f'{mode}-{units}'
            r, body = run(mode, units, 'a')
            assert (r, body) == run(mode, units, 'b')
            rows = r['records']
            good = [v for v in rows if v.get('relocation_qualified')]
            print(tag, 'twice', 'roots', sum(x[-1] for x in r['roots']), '/42',
                  'chain', len(good), '/', len(rows), 'raw', sum(v['raw_equal_bytes'] for v in good),
                  '/', sum(v['source_length'] for v in good), 'fixed', sum(v['non_relocation_bytes'] for v in good),
                  'fields', sum(len(v['relocations']) for v in good),
                  'misses', [(hex(v['start']), v['source_length']) for v in rows if v not in good])
            if tag == 'delta-17':
                for v in rows:
                    print(hex(v['start']), hex(v['end']), 'raw', v['raw_equal_bytes'], 'fixed',
                          v['non_relocation_bytes'], 'fields', len(v['relocations']), 'LSDA',
                          len(v.get('lsda', ''))//2)
            assert len(good) == len(rows) or tag != 'delta-17'
            results[tag] = r
            files[tag+'.bin'] = body
    for n in [15, 16, 17]:
        stock, delta, six, nine = [results[f'{m}-{n}'] for m in ['stock', 'delta', '6', '9']]
        assert stock['lock_sha256'] == delta['lock_sha256']
        assert stock['roots'] == delta['roots'] == six['roots'] == nine['roots']
        left, right = [{x['start']: x['source_body_sha256'] for x in r['records']}
                       for r in [stock, delta]]
        assert {a for a in left if left[a] != right[a]} == {0x5c4e200, 0x5c4e0c0}
    files['records.json'] = (json.dumps(dict(target_sha256=SHA, comparisons=results),
                                        separators=(',', ':'))+'\n').encode()
    assert sys.argv[1:] in ([], ['--write'])
    for name, data in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
