"""Replay the native-tls shutdown call chain and discriminate its byte twin."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-tls-openssl-read')
from compare_tls import READ, ROOTS, STOP, OTHER, SHA, caller, digest, edges, inspect, read
from reader import compare, text

HERE = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
CONTEXT = 0x1703390
ERROR = '0x5d00970'


def imports(path):
    with path.open('rb') as f:
        elf = ELFFile(f)
        vers = elf.get_section_by_name('.gnu.version')
        names = {aux['vna_other']: (lib.name, aux.name)
                 for lib, items in elf.get_section_by_name('.gnu.version_r').iter_versions()
                 for aux in items}
        dyn = elf.get_section_by_name('.dynsym')
        found = {}
        for section, kind in [('.rela.dyn', 6), ('.rela.plt', 7)]:
            for ref in elf.get_section_by_name(section).iter_relocations():
                if ref['r_info_type'] != kind:
                    continue
                i = ref['r_info_sym']
                key = dyn.get_symbol(i).name
                if key not in ('SSL_shutdown', 'SSL_read_ex', 'SSL_get_rbio', 'BIO_get_data', '_Unwind_Resume'):
                    continue
                lib, version = names[vers.get_symbol(i)['ndx']]
                if key.startswith('SSL_'):
                    assert (lib, version) == ('libssl.so.3', 'OPENSSL_3.0.0')
                elif key == 'BIO_get_data':
                    assert (lib, version) == ('libcrypto.so.3', 'OPENSSL_3.0.0')
                else:
                    assert (lib, version) == ('libgcc_s.so.1', 'GCC_3.0')
                assert key not in found
                found[key] = dict(soname=lib, version=version, slot=ref['r_offset'], kind=kind)
        assert len(found) == 5
        return found


def controls(row, body):
    start = row['start']
    target = read(start, len(body), '.text')
    fields = row['relocations']
    mask = {x['offset']+j for x in fields for j in range(4)}
    assert len(mask) == len(fields)*4
    for i in range(len(target)):
        if i in mask:
            continue
        bad = target[:i]+bytes([target[i]^1])+target[i+1:]
        assert compare(body, bad, fields)['non_relocation_difference_offsets'] == [i]
    for i in range(len(fields)):
        assert not compare(body, target, fields[:i]+fields[i+1:])['relocation_qualified']
    return dict(flips=len(target)-len(mask), omissions=len(fields))


def build(run, mode):
    base = Path('work/tls-shutdown-115')/run
    assert (base/'Cargo.lock').read_bytes() == (HERE/'Cargo.lock').read_bytes()
    d = base/mode
    with ExitStack() as stack:
        funcs = defaultdict(list)
        paths = [p for p in sorted(d.glob('driver.*.rcgu.o'))
                 if p.name.split('.')[1] in ('driver', 'stream', 'conversion')]
        for p in paths:
            obj = ELFFile(stack.enter_context(p.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                    funcs[sym.name].append((obj, sym))
        def select(a):
            pair, = [pair for k, pairs in funcs.items() if k.startswith(ROOTS[a]) for pair in pairs]
            return pair
        pair = select(STOP)
        body, stop = inspect(*pair, STOP)
        _, short = inspect(*select(READ), READ)
        context, = [pair for k, items in funcs.items() if '12with_context17' in k
                    for pair in items if pair[1]['st_size'] == 191 and
                    any(f['symbol'] == stop['symbol'] for f in text(*pair)[2])]
        _, ctx = inspect(*context, CONTEXT)
        assert all(r['relocation_qualified'] for r in (stop, short, ctx))
        assert not stop['lsda'] and ctx['lsda']
        assert [(r['offset'], r['kind']) for r in stop['relocations']] == [
            (22, 9), (69, 4), (136, 9), (180, 4), (211, 9), (326, 9)]
        stop["source_offset"] = 0
        stop['caller'] = caller(STOP)
        short['caller'] = caller(READ)
        h = {}
        edges(stop, funcs, h)
        assert set(h) == {'0x16d4f20', ERROR, '0x17263b0'}
        edges(short, funcs, h)
        unwind = ctx['relocations'][-1]
        assert (unwind['symbol'], unwind['destination']) == ('_Unwind_Resume', '0x63f0a50')
        edges(dict(relocations=ctx['relocations'][:-1]), funcs, h)
        linked = h.pop(hex(STOP))
        assert linked['symbol'] == stop['symbol'] and linked['source_body_sha256'] == digest(body)
        assert set(h) == {'0x16d4f20', ERROR, '0x17263b0', '0x16ce230', '0x16fcc10', '0x1704360'}
        failures = {k for k, r in h.items() if not r.get('relocation_qualified')}
        assert failures == ({ERROR} if mode == 'control' else set())
        assert h[ERROR]['source_length'] == 182
        if mode == 'control':
            assert len(h[ERROR]['non_relocation_difference_offsets']) == 20
        _, twin = inspect(*pair, OTHER)
        assert twin['relocation_qualified']
        twin['caller'] = caller(OTHER)
        alternate = {}
        edges(twin, funcs, alternate)
        assert len(alternate['0x14cdba0']['non_relocation_difference_offsets']) == 15
        drop = alternate['0x15dd590']
        assert drop['source_length'] == 209 and drop['end']-drop['start'] == 173
        if mode == 'split':
            assert len(alternate['0x15ea120']['non_relocation_difference_offsets']) == 20
        return body, dict(records=[stop], context=ctx, read=short, helpers=h,
                          twin=twin, twin_helpers=alternate, objects=len(paths),
                          imports=imports(d/'driver'), controls=controls(stop, body))


def main():
    assert digest(NODE.read_bytes()) == SHA
    target = imports(NODE)
    plt = read(0x63f0a50, 6, '.plt')
    assert plt[:2] == b'\xff\x25'
    assert 0x63f0a56+struct.unpack('<i', plt[2:])[0] == target['_Unwind_Resume']['slot']
    print('Linux x86-64 node #115', SHA)
    data = {}
    for mode in ('split', 'control'):
        body, result = build('a', mode)
        assert (body, result) == build('b', mode)
        if mode == 'split':
            positive = body
        else:
            assert body == positive
        data[mode] = result
        print(mode, 'two builds', digest(body), result['controls'])
        for row in [*result['records'], result['context'], result['read'], *result['helpers'].values(),
                    result['twin'], *result['twin_helpers'].values()]:
            print(hex(row['start']), row['source_length'], row['end']-row['start'],
                  row.get('raw_equal_bytes'), row.get('relocation_qualified'),
                  row.get('non_relocation_difference_offsets', [])[:8])
    result = data['split']
    assert digest(body) == result['records'][0]['source_body_sha256']
    result.update(target_sha256=SHA, target_imports=target, control=data['control'],
                  lock_sha256=digest((HERE/'Cargo.lock').read_bytes()))
    for name, blob in [('shutdown.bin', positive), ('records.json', (json.dumps(result, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(blob)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == blob


if __name__ == '__main__':
    main()
