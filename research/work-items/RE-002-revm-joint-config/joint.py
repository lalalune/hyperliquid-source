"""Compare the REVM initializer and both dispatch tables from one final link."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-revm-output-slots',
                'research/work-items/RE-002-revm-msm-zeroize']
import msm
from outputs import BASE, DIS, descriptors
from reader import SHA, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
INIT = 0x5c18c60
JUMP = 0x94278c
RUNS = [('abase', 15), ('abase', 16), ('aold', 15), ('akzg', 15),
        ('alate', 15), ('ahash', 15)]


def tables(obj, sym, root):
    """Each half uses a separate base. Require all destinations to be instruction starts."""
    body = read(INIT, root['source_length'], '.text')
    starts = {i.address for i in DIS.disasm(body, INIT)}
    fields = [r for r in root['relocations'] if r['symbol'].startswith('.rodata.')]
    assert [(r['offset'], r['addend'], r['destination']) for r in fields] == [
        (1949, -4, hex(JUMP)), (3735, 72, hex(JUMP))]
    name = fields[0]['symbol']
    assert fields[1]['symbol'] == name and constant(obj, name) == bytes(152)
    refs = list(relocations(obj, name))
    assert [r['offset'] for r in refs] == list(range(0, 152, 4))
    for r in refs:
        off = r['offset']
        assert r['kind'] == 2 and r['symbol'] == '.text.' + sym.name
        # For PC32 the entry's own VA is P. The switch adds the table base.
        expected = INIT + r['addend'] - off
        word, = struct.unpack('<i', read(JUMP+off, 4, '.rodata'))
        dest = JUMP + (off//76)*76 + word
        assert JUMP + word == expected and dest in starts
        assert JUMP + (word ^ 1) != expected
        r.update(word=word, target=hex(dest))
    return refs


def gather(folder, stack, units):
    paths = sorted(folder.glob('*.revm_precompile-*.o'))
    assert len(paths) == units
    objects, funcs = [], {}
    for path in paths:
        obj = ELFFile(stack.enter_context(path.open('rb')))
        objects.append(obj)
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                if s.name in funcs:
                    assert s['st_info']['bind'] == 'STB_LOCAL'
                funcs[s.name] = (obj, s)
    return objects, funcs


def helpers(rows, funcs, blob):
    found, external = {}, set()
    for row in rows:
        for ref in row['relocations']:
            k = ref['symbol'].removeprefix('.text.')
            if ref['kind'] not in (4, 9):
                continue
            a = int(ref.get('relative', ref['destination']), 16)
            if k not in funcs:
                external.add((k, hex(a)))
                continue
            assert a in frames
            obj, s = funcs[k]
            if ref['symbol'].startswith('.text.'):
                assert funcs[k][0] is funcs[row['symbol']][0]
            if a in found:
                assert found[a]['symbol'] == k
                continue
            if a == 0x5c37280:
                # No fields to omit on this shared cleanup loop.
                _, code, fields = text(obj, s)
                r = msm.measure(obj, s, a)
                assert not fields and r['raw_equal'] and len(code) == 173
                assert code != read(a+1, len(code), '.text')
            elif a == 0x5c1a260:
                # The earlier reader handles only PC-relative fields. Keep the TLS
                # offsets and compare text without claiming unwind or TLS placement.
                _, code, fields = text(obj, s)
                r = msm.measure(obj, s, a)
                tls = [x for x in fields if x['kind'] == 23]
                assert [x['offset'] for x in tls] == [95, 118, 184, 211]
                for x in tls:
                    assert 'PER_HASHER_NONDETERMINISM' in x['symbol']
                    assert struct.unpack('<i', read(a+x['offset'], 4))[0] == -1400
                r['tls_displacement'] = -1400
            else:
                code, r = inspect(obj, s, a)
            r.update(source_offset=len(blob))
            blob.extend(code)
            found[a] = r
    return list(found.values()), sorted(external)


def run(mode, units, copy, full):
    folder = Path('work/i22joint', mode, str(units)+copy)
    with ExitStack() as stack:
        objects, funcs = gather(folder, stack, units)
        obj, sym = next(v for k, v in funcs.items() if '16init_precompiles17h' in k)
        _, methods = descriptors(obj, sym)
        vt = msm.table(objects, funcs)
        entries = [(INIT, sym.name, None)]
        entries += [(m['pointer'], m['symbol'], m['address']+24) for m in methods]
        entries += [(x['comparison']['start'], x['comparison']['symbol'],
                     msm.VT+x['offset']) for x in vt]
        assert len({a for a, _, _ in entries}) == len(entries) == 42
        rows, blob = [], bytearray()
        for a, k, ptr in entries:
            if ptr is not None:
                assert slots[ptr] == a
            if full:
                code, r = inspect(*funcs[k], a)
                assert r.get('relocation_qualified') or (units == 16 and a == 0x5beb600 and len(code) == 1258)
            else:
                r = msm.measure(*funcs[k], a)
                _, code, _ = text(*funcs[k])
                if r.get('relocation_qualified'):
                    del r['relocations']
            r.update(pointer_va=ptr, source_offset=len(blob))
            blob.extend(code)
            rows.append(r)
        report = dict(roots=rows, lock_sha256=digest((folder.parent/'Cargo.lock').read_bytes()))
        if full:
            root = rows[0]
            seen = set()
            for x in root['relocations']:
                if not x['symbol'].startswith('.data.rel.ro.'):
                    continue
                addr = int(x['destination'], 16)
                raw = constant(obj, x['symbol'])
                assert len(raw) == 56 and raw == read(addr, 56, '.data.rel.ro')
                ref, = relocations(obj, x['symbol'])
                assert ref['symbol'].removeprefix('.text.') == methods[(addr-BASE)//56]['symbol']
                seen.add(addr)
            assert seen == {m['address'] for m in methods}
            report['switches'] = tables(obj, sym, root)
            report['helpers'], report['external'] = helpers(rows[:24], funcs, blob)
            report['descriptors'] = methods
            providers = [r for r in rows[24:] if r.get('relocation_qualified')]
            extra, refs = helpers(providers, funcs, blob)
            report.update(provider_helpers=extra, provider_external=refs)
            targets = rows + report['helpers'] + extra
            assert len({r['start'] for r in targets}) == len(targets)
            assert len(extra) == (28 if units == 15 else 26)
            missing = {r['start'] for r in extra if not r.get('relocation_qualified')}
            assert missing == ({0x5c1e640, 0x5c1eae0} | ({0x5c331e0} if units == 15 else set()))
        return report, bytes(blob)


def main():
    print('Linux x86-64 node #115', SHA)
    results = {}
    files = {}
    for mode, n in RUNS:
        name = mode+str(n)
        full = mode == 'abase'
        result, body = run(mode, n, 'a', full)
        assert (result, body) == run(mode, n, 'b', full)
        results[name] = result
        rows = result['roots']
        bad = [(hex(r['start']), r['source_length']) for r in rows if not r.get('relocation_qualified')]
        print(name, 'two passes', 'init', rows[0]['source_length'], 'gaps', bad)
        if full:
            files['joint.bin' if n == 15 else 'default.bin'] = body
            assert len(result['helpers']) == 28
            assert len(bad) == (0 if n == 15 else 1)
            print('All 38 jump destinations verified, low bit changes rejected')
            print('Shift, bit flip and first field omission rejected for each qualified root')
            for group, items in [('initializer', rows[:1]), ('wrappers', rows[1:24]),
                                 ('provider', rows[24:]), ('helpers', result['helpers']),
                                 ('provider helpers', result['provider_helpers'])]:
                good = [r for r in items if r.get('relocation_qualified')]
                print(group, len(good), '/', len(items), 'qualified bytes',
                      sum(x['source_length'] for x in good), 'raw', sum(x['raw_equal_bytes'] for x in good),
                      'fixed', sum(x['non_relocation_bytes'] for x in good),
                      'fields', sum(len(x['relocations']) for x in good),
                      'LSDA', sum(len(x.get('lsda',''))//2 for x in good))
                for x in items:
                    if x not in good:
                        print(hex(x['start']), x['source_length'], 'vs', x['end']-x['start'])
        else:
            files[name+'.bin'] = body
    expected = {'abase16': {0x5beb600}, 'alate15': set(), 'akzg15': {0x5bebb30},
                'aold15': {INIT, 0x5c3ae10, 0x5beb600},
                'ahash15': {INIT, 0x5bec910, 0x5c1b980, 0x5c1c200, 0x5c1c5d0, 0x5c1d370, 0x5c1d0c0}}
    for name, gaps in expected.items():
        rows = results[name]['roots']
        assert {r['start'] for r in rows if not r.get('relocation_qualified')} == gaps
        for x, y in zip(results['abase15']['roots'], rows, strict=True):
            assert x['start'] == y['start']
            assert (x['source_body_sha256'] != y['source_body_sha256']) == (x['start'] in gaps)
    for name in ['abase15', 'abase16']:
        gaps = {h['start'] for h in results[name]['helpers'] if not h.get('relocation_qualified')}
        assert gaps == (set() if name == 'abase16' else
                        {0x5c06630, 0x5c06830, 0x5c06b20, 0x5c06f50, 0x5c1b070})
    data = dict(target_sha256=SHA, comparisons=results)
    files['records.json'] = (json.dumps(data, separators=(',', ':'))+'\n').encode()
    assert sys.argv[1:] in ([], ['--write'])
    for name, raw in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(raw)
        assert (HERE/name).read_bytes() == raw


if __name__ == '__main__':
    main()
