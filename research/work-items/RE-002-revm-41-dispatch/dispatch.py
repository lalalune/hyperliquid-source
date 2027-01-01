"""Static verification of one REVM 41 graph and paired codegen controls."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-revm-secp-features',
                'research/work-items/RE-002-revm-context-features']
from compare_sec import chain
from joint import (DIS, INIT, SHA, descriptors, digest, frames, gather, inspect, msm,
                   read, slots, tables)
from importlib.util import module_from_spec, spec_from_file_location
spec = spec_from_file_location("context_features", "research/work-items/RE-002-revm-context-features/verify.py")
ctx = module_from_spec(spec)
spec.loader.exec_module(ctx)

HERE = Path(__file__).resolve().parent
BUILD = Path('work/i24joint')


def contexts(folder, blob):
    found = {a: [] for a in ctx.ROLES}
    for path in sorted(folder.glob('*.hl_i3929_ra_lib-*.o')):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or 'revm_' not in s.name:
                    continue
                for a, (role, n) in ctx.ROLES.items():
                    if role+'17h' not in s.name or s['st_size'] != n:
                        continue
                    assert frames[a]['end'] == a+n
                    target = read(a, n, '.text')
                    sec, code, fields = ctx.text(obj, s)
                    result = ctx.compare(code, target, fields)
                    row = dict(start=a, end=a+n, symbol=s.name, frame=frames[a], source_length=n,
                               source_body_sha256=digest(code), target_body_sha256=digest(target),
                               relocations=fields, **result)
                    if result['relocation_qualified']:
                        row.update(ctx.unwind(obj, sec, frames[a]))
                        row['relocations'] = ctx.references(obj, a, target, fields, code)
                        assert not ctx.compare(code, read(a+1, n, '.text'), fields)['relocation_qualified']
                        bad = bytes([target[0]^1])+target[1:]
                        assert ctx.compare(code, bad, fields)['non_relocation_difference_offsets'] == [0]
                    found[a].append((row, code))
    assert slots[0x6441210+8*0x51] == slots[0x6441f00+8*0x51] == ctx.MLOAD
    assert slots[0x6441210+8*0x47] == ctx.OTHER and slots[0x6441f00+8*0x47] == ctx.BAL
    for a, choices in found.items():
        choices.sort(key=lambda rc: (len(rc[0]['non_relocation_difference_offsets']), rc[0]['symbol']))
        row, body = choices[0]
        for site in ctx.CALLS.get(a, []):
            assert read(site, 5, '.text') == b'\xe8'+struct.pack('<i', a-site-5)
        alternatives = []
        for r, code in choices[1:]:
            if r['relocation_qualified']:
                assert code == body
            alternatives.append([r['symbol'], digest(code), r['non_relocation_difference_offsets']])
        row.update(source_offset=len(blob), other_candidates=alternatives, direct_calls=ctx.CALLS.get(a, []))
        blob.extend(body)
        yield row


def probe(tag, copy, size, helper_miss):
    folder = BUILD / (tag+copy)
    n = int(tag.split('-')[1])
    lock = folder/'Cargo.lock'
    if not tag.startswith('late'):
        assert lock.read_bytes() == (HERE/'probe.lock').read_bytes()
    original = (BUILD/'base-15a/hazmat.rs').read_text()
    needle = '    fn verify_prehashed('
    assert original.count(needle) == 1 and '#[inline]' not in original.split(needle)[0].splitlines()[-1]
    expected = original.replace(needle, '    #[inline]\n'+needle) if 'hint' in tag else original
    assert (folder/'hazmat.rs').read_text() == expected
    build = list(map(json.loads, (folder/'build.json').read_text().splitlines()))
    exe, = [r for r in build if r.get('executable') and r['target']['name'] == 'revm_dispatch41']
    assert not exe['fresh']
    chosen = {r['package_id'].split('#')[-1]: r['features'] for r in build
              if 'features' in r and r.get('target', {}).get('name') in ('alloy_primitives', 'revm', 'revm_precompile',
                                                     'ecdsa', 'ruint', 'secp256k1')}
    assert 'rand' in chosen['alloy-primitives@1.6.1']
    assert {'optional_no_base_fee', 'optional_block_gas_limit', 'optional_balance_check'} <= set(chosen['revm@41.0.0'])
    assert 'ruint@'+('1.21.1' if tag.startswith('late') else '1.18.0') in chosen
    misses = {0x5c1b980, 0x5c1c5d0, 0x5c1d370} if n == 17 else set()
    report, body = chain(folder, lock, folder, 'delta', n, misses, size, [0x5c3be70] if helper_miss else [])
    blob = bytearray(body)
    rows = {r['start']: r for r in report['records']}
    chosen['ecdsa@0.16.9'] = chosen.pop('0.16.9')
    report.update(packages=chosen, hazmat_sha256=digest(expected.encode()))
    with ExitStack() as stack:
        objects, funcs = gather(folder, stack, n)
        init, = [v for k, v in funcs.items() if '16init_precompiles17h' in k]
        methods = descriptors(*init)[1]
        entries = [(INIT, init)]
        entries += [(m['pointer'], funcs[m['symbol']]) for m in methods]
        entries += [(e['comparison']['start'], funcs[e['comparison']['symbol']]) for e in msm.table(objects, funcs)]
        for a, entry in entries:
            code, row = inspect(*entry, a)
            assert bool(row.get('relocation_qualified')) == (a not in misses)
            if a in rows:
                assert a in (0x5bed5e0, 0x5bed640) and row['source_body_sha256'] == rows[a]['source_body_sha256']
                continue
            row.update(source_offset=len(blob))
            blob.extend(code)
            rows[a] = row
        report['switches'] = tables(*init, rows[INIT])
        report['descriptors'] = methods
    for row in contexts(folder, blob):
        assert row['start'] not in rows
        rows[row['start']] = row
    run = rows[ctx.RUN]
    late = tag.startswith('late')
    assert len(run['non_relocation_difference_offsets']) == (36 if late else 0)
    refs = [x for x in run['relocations'] if 680 <= x['offset'] < 732]
    assert [x['offset'] for x in refs] == ([704, 728] if late else [708, 728])
    assert 'drop_slow' in refs[int(late)]['symbol']
    assert refs[int(not late)]['symbol'] == '_rjem_sdallocx'
    j = run['source_offset']
    def block(raw):
        return [[i.address, i.bytes.hex(), i.mnemonic, i.op_str]
                for i in DIS.disasm(raw, 0) if 680 <= i.address < 732]
    report['run_cleanup'] = dict(probe=block(blob[j:j+1826]), target=block(read(ctx.RUN, 1826)))
    if size == 762:
        child = rows[0x5c3be70]
        assert child['source_length'] == (1658 if helper_miss else 1278)
        assert any('to_affine' in f['symbol'] and f['offset'] == 846
                   for f in child['relocations']) == (not helper_miss)
    report['records'] = list(rows.values())
    return report, bytes(blob)


def main():
    print('Linux x86-64 node #115', SHA)
    assert sys.argv[1:] in ([], ['--write'])
    results = {}
    files = {}
    for tag, size in [('base-15', 565), ('base-17', 762), ('hint-15', 762),
                      ('late-15', 733), ('latehint-15', 873)]:
        r, body = probe(tag, 'a', size, tag == 'hint-15')
        assert (r, body) == probe(tag, 'b', size, tag == 'hint-15')
        results[tag] = r
        assert len(r['records']) == (66 if size == 762 else 63)
        expect = {'base-17': {0x5c1b980, 0x5c1c5d0, 0x5c1d370}, 'hint-15': {0x5c3be70},
                  'base-15': {0x5c1eae0}}.get(tag, {0x5c1eae0, ctx.RUN})
        assert {x['start'] for x in r['records'] if not x.get('relocation_qualified')} == expect
        files[tag+'.bin'] = body
        rows = r['records']
        good = [x for x in rows if x.get('relocation_qualified')]
        print(tag, 'twice', len(good), '/', len(rows), 'raw', sum(x['raw_equal_bytes'] for x in good),
              '/', sum(x['source_length'] for x in good), 'fixed', sum(x['non_relocation_bytes'] for x in good),
              'fields', sum(len(x['relocations']) for x in good),
              'misses', [(hex(x['start']), x['source_length']) for x in rows if x not in good])
        if tag == 'hint-15':
            for x in sorted(good, key=lambda x: x['start']):
                print(hex(x['start']), hex(x['end']), 'raw', x['raw_equal_bytes'], 'fixed',
                      x['non_relocation_bytes'], 'fields', len(x['relocations']), 'LSDA', len(x.get('lsda',''))//2)
    for a, b in [('base-15', 'hint-15'), ('late-15', 'latehint-15')]:
        for key in ('packages', 'lock_sha256', 'roots'):
            assert results[a][key] == results[b][key]
    files['records.json'] = (json.dumps(dict(target_sha256=SHA, builds=results), separators=(',', ':'), sort_keys=True)+'\n').encode()
    for name, data in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
