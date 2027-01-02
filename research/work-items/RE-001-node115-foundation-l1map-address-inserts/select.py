#!/usr/bin/env python3
"""Build rows.rs for each layout twice and write census.json and bodies.bin for three #115 L1Map inserts.

Run from the repository root: python3 -B PACKET/select.py OUT_DIR [--write]
Without --write the fresh result must equal the committed census.json and bodies.bin.
Shared checks (Target, Obj, operand_check, byte_progress.compare) come from RE-008-alt-state-decoders/census.py.
Nothing that is built here is executed except the Rust unit tests of rows.rs.
"""
import hashlib, importlib.util, json, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location('census', 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
MAP = HERE.parent / 'RE-001-node115-foundation-l1map-insert-inlined'
DRIVER = HERE.parent / 'RE-001-node115-l1map-composite-rows/driver.rs'
# cfg: (#115 start, value layout)
TARGETS = {
    'pow': (0x4dda030, 'Pair<Option<u64>, [u64; 11]>'),
    'w9': (0x4dd4f80, '[u64; 9]'),
    'onz': (0x4ddab60, 'Option<NonZeroU64>'),
}


def run(cmd):
    print('$', ' '.join(map(str, cmd)), flush=True)
    subprocess.run(cmd, check=True)


def build(out, cfg):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    rust = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
            '-Coverflow-checks=on', '-Ccodegen-units=16', '--out-dir', out, '-Csymbol-mangling-version=v0',
            '--cfg', cfg, '--remap-path-prefix', f'{MAP}=base']
    run(rust + ['--crate-type=lib', '-Clinker-plugin-lto', HERE / 'rows.rs'])
    run(rust + ['--crate-type=cdylib', '-Clto=thin', '-Csave-temps', '--extern', f'rows={out}/librows.rlib', DRIVER])
    found = []
    for path in sorted(out.glob('driver.rows.*.rcgu.o')):
        obj = census.Obj(path)
        found += [(obj, fn) for fn in obj.funcs if '5L1Map' in fn[0] and '6insert' in fn[0]]
    if not (len(found) == 1):
        raise AssertionError([f[1][0] for f in found])
    return found[0]


def main():
    out, write = Path(sys.argv[1]), '--write' in sys.argv[2:]
    t = census.Target()
    print('node #115', census.SHA)
    run(['rustc', '+1.95.0', '-V'])
    for path in [HERE / 'rows.rs', DRIVER, MAP / 'src/l1_map/mod.rs', MAP / 'src/l1_map/entry.rs']:
        print(path, hashlib.sha256(path.read_bytes()).hexdigest())
    pool, windows = bytearray(), []
    for cfg, (start, layout) in sorted(TARGETS.items(), key=lambda kv: kv[1][0]):
        (obj, fn), (obj2, fn2) = build(out / cfg / 'first', cfg), build(out / cfg / 'second', cfg)
        if not (fn[1] == fn2[1]):
            raise AssertionError('two builds differ')
        body, end = fn[1], t.fde[start]
        target = t.read(start, end - start)
        if not (len(body) == end - start):
            raise AssertionError((cfg, len(body), end - start))
        counts, bad, _ = census.operand_check(t, obj, fn, start)
        if not (not bad):
            raise AssertionError(bad)
        rows = census.rows_for(fn)
        result = census.byte_progress.compare(body, target, rows)
        if not (result['relocation_qualified']):
            raise AssertionError(cfg)
        masked = {r['offset'] + i for r in rows for i in range(4)}
        for i in range(len(body)):
            if i not in masked:
                flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
                if not (not census.byte_progress.compare(flipped, target, rows)['relocation_qualified']):
                    raise AssertionError()
        try:
            census.byte_progress.compare(body[:-1], target, rows)
            raise AssertionError('a shortened body was accepted')
        except ValueError:
            pass
        print(cfg, hex(start), hex(end), 'length', len(body), 'fields', len(rows), 'raw equal', result['raw_equal_bytes'],
              'outside fields', len(body) - len(masked), '/', len(body) - len(masked), 'operands', dict(sorted(counts.items())))
        for r in rows:
            field = int.from_bytes(target[r['offset']:r['offset'] + 4], 'little', signed=True)
            print('   +0x%x type %d -> 0x%x %s' % (r['offset'], r['type'], start + r['offset'] + 4 + field, r['symbol'][:110]))
        windows.append({'start': start, 'end': end, 'component': 'foundation', 'dependency': None,
                        'symbol': f'foundation base/src/l1_map L1Map<[u8; 20], {layout}>::insert [layout stand-in types]',
                        'offset': len(pool), 'body_sha256': hashlib.sha256(body).hexdigest(),
                        'target_body_sha256': hashlib.sha256(target).hexdigest(),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
                        'relocations': [{k: v for k, v in r.items() if k != 'symbol'} for r in rows]})
        pool += body
    obj, fn = build(out / 's36' / 'control', 's36')
    print('control s36 0x4dd8960: rows.rs with the 36-byte witness gives', len(fn[1]), 'bytes against', t.fde[0x4dd8960] - 0x4dd8960)
    if not (len(fn[1]) == 1347 != t.fde[0x4dd8960] - 0x4dd8960):
        raise AssertionError()
    doc = {'target_sha256': census.SHA, 'crate': 'rows', 'windows_total': len(windows),
           'bytes_total': sum(w['end'] - w['start'] for w in windows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(windows),
           'not_selected': {}, 'windows': windows}
    text = json.dumps(doc, separators=(',', ':')) + '\n'
    for name, data in (('census.json', text.encode()), ('bodies.bin', bytes(pool))):
        if write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError(name + ' differs from the committed file')
        print(name, hashlib.sha256(data).hexdigest())
    print('windows', len(windows), 'bytes', doc['bytes_total'], 'raw equal', doc['raw_equal_bytes'])


if __name__ == '__main__':
    main()
