"""RE-005 / #3912. The a field in OrderWireSerde under ContentSerializer."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('spot', HERE.parent / 'RE-005-i3912-spot-deploy-pair/check.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
M, R, require = S.M, S.R, S.require
# OrderAction call, vector field, asset field, name operand, name VA.
PATHS = {
    0x28926d0: (0x2d434b3, 0x2512890, 0x25119a0, 101, 0x5edf4d),
    0x2893090: (0x2d43a03, 0x2510960, 0x2514470, 92, 0x5edf4d),
    0x3be3a60: (0x36add23, 0x45a6560, 0x45a5a50, 41, 0x7db4ea),
    0x3be3f10: (0x36ad563, 0x45a68d0, 0x45a76f0, 34, 0x7db4ea),
}
REUSE = {0x3be3a60, 0x3be3f10}


def build(output, bare=False):
    require(not output.exists(), 'use fresh build output')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        tree = Path(tmp)
        S.prepare(tree, patch=False)
        driver = (HERE / 'driver.rs').read_text(encoding="utf-8")
        asset = 'crate::vote_global::AssetWire'
        if bare:
            driver = driver.replace('node115_alt_trading_action_serialize::vote_global::AssetWire', 'u32')
        else:
            path = tree / M.PKG / 'src/types.rs'
            text = path.read_text(encoding="utf-8")
            require('pub struct OrderWireSerde {\n    pub a: u32,' in text, 'order model')
            text = text.replace('pub a: u32,', f'pub a: {asset},', 1)
            path.write_text(text.replace('a: asset,', f'a: {asset}(asset),', 1), encoding="utf-8")
        (tree / M.HARNESS / 'src/bin/order.rs').write_text(driver, encoding="utf-8")
        env = dict(os.environ, CARGO_BUILD_JOBS='5', RUSTFLAGS='-C save-temps',
                   CARGO_TARGET_DIR=str(output.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='2')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '--target', R.TRIPLE, '--manifest-path', str(tree / M.HARNESS / 'Cargo.toml'),
                        '--bin', 'order', '--', '-Ccodegen-units=4'], check=True, env=env)


def functions(directory):
    funcs, objects, shared = {}, {}, {}
    for path in sorted((directory / R.TRIPLE / 'release/deps').glob('order-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        found, data = R.read_object(path)
        shared.update(data)
        for n, x, f in found:
            funcs[n], objects[n] = (x, f), path
    for n, (x, fields) in funcs.items():
        funcs[n] = x, [(r, shared.get(w[1], w) if w[0] == 'symbol' and r['kind'] == 2 else w)
                       for r, w in fields]
    names = [n for n in funcs if 'types..Order$GT$9serialize' in n]
    print('Order serializer sizes', sorted(len(funcs[n][0]) for n in names))
    return funcs, objects, names


def collect(image, directory):
    funcs, objects, names = functions(directory)
    selected = {}
    for a in PATHS:
        name, = [n for n in names if len(funcs[n][0]) == len(image.body(a))]
        selected[a] = ((name, *funcs[name]), 'literals')
    records, data = R.records(image, selected, b'')
    for r in records:
        a = r['start']
        (name, x, fields), _ = selected[a]
        M.unwind(image, objects[name], name, a)
        r.update(instance=name, helpers=S.children(image, a, fields, funcs),
                 destinations=[image.operand(a, f['offset']) for f, _ in fields],
                 target_sha256=R.digest(image.body(a)), comparison=R.compare(x, image.body(a), r['relocations']))
    return dict(target_sha256=R.SHA, records=records), data


def check_cleanup(image, rows):
    # Existing foundation twins. Compare the two GOT operands as well as the unmasked bytes.
    anchor = image.body(0x3d11330)
    require(len(anchor) == 48, 'drop anchor')
    for row in rows:
        drop = 0x29322b0 if row['start'] < 0x3000000 else 0x3d0d230
        child = row['helpers'][hex(drop)]
        sites = [f['offset'] for f, d in zip(row['relocations'], row['destinations']) if d == drop]
        require(sites == ([847, 976] if len(image.body(row['start'])) == 994 else [1047, 1179]),
                'Order cleanup edges')
        require(child['status'] == 'fixed bytes equal' and 'OrderWireSerde' in child['symbol'],
                'Order drop build')
        fields = [f for f, _, _ in child['operands']]
        require([(f['offset'], f['width'], f['kind'], f['addend']) for f in fields] ==
                [(20, 4, 9, -4), (42, 4, 9, -4)], 'drop relocations')
        require(R.compare(anchor, image.body(drop), fields)['relocation_qualified'], 'drop body')
        for f, ref, dst in child['operands']:
            require(ref == ['symbol', '_rjem_sdallocx'] and dst == 0x64df4a0 ==
                    image.operand(0x3d11330, f['offset']), 'drop GOT destination')
    import struct
    via = [(info, addend) for dst, info, addend in
           struct.iter_unpack('<QQq', image.at(0x6be8, 0x163cc8)) if dst == 0x64df4a0]
    require(via == [(8, 0x635de30)] and len(image.body(0x635de30)) == 165, 'drop RELATIVE')
    print('8 cleanup edges, 0x29322b0 and 0x3d0d230 match 0x3d11330, both operands 0x64df4a0 -> 0x635de30')


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA and len(data) == 2191, 'identity or extent')
    rows = doc['records']
    require([r['start'] for r in rows] == list(PATHS), 'target set')
    print(R.SHA, R.measure(image, rows, data))
    for r in rows:
        a = r['start']
        site, caller, asset, operand, literal = PATHS[a]
        target, fields = image.body(a), r['relocations']
        offset = r['source_offset']
        x = data[offset:offset + len(target)]
        if len(target) == 994:
            vector_size, order_call, asset_call, key = 743, 255, 262, 248
            stride, code = 157, '4d6bf638'
        else:
            vector_size, order_call, asset_call, key = 871, 287, 292, 273
            stride, code = 173, '4c6be338'
        S.direct(image, site, caller)
        S.direct(image, caller + order_call, a)
        S.direct(image, a + asset_call, asset)
        require(len(image.body(caller)) == vector_size and image.at(caller + stride, 4) == bytes.fromhex(code),
                'input stride')
        require(R.digest(target) == r['target_sha256'] and R.compare(x, target, fields) == r['comparison'],
                'fixed comparison')
        require(all(f['kind'] in (2, 4, 9) and f['addend'] == -4 for f in fields), 'mask')
        dests = [image.operand(a, f['offset']) for f in fields]
        require(dests == r['destinations'] and dests[:2] == [0x41c57f0] * 2, 'operands')
        require([bytes.fromhex(v) for k, v in r['refers'] if k == 'bytes'] ==
                [b'OrderWireSerde', b'a', b'b', b'p', b's', b'r', b't', b'c'], 'wire keys')
        require(image.operand(asset, operand) == literal
                and image.at(literal, 9) == b'AssetWire', 'asset wrapper')
        for addr, h in r['helpers'].items():
            d = int(addr, 16)
            if 'target_sha256' in h:
                require(R.digest(image.body(d)) == h['target_sha256'], 'child digest')
            for f, w, dst in h.get('operands', []):
                require(image.operand(d, f['offset']) == dst and
                        R.refers(image, d, f['offset'], w) is not False, 'child operand')
        for off in (0, asset_call, len(x) - 1 - 4):
            changed = bytearray(x)
            changed[off] ^= 1
            require(not R.compare(changed, target, fields)['relocation_qualified'], 'corrupt byte')
        require(not R.refers(image, a, key, ('bytes', b'b'.hex())), 'wrong key')
        print(hex(a), r['comparison']['raw_equal_bytes'], 'raw', len(fields), 'relocations',
              S.Counter(h['status'] for h in r['helpers'].values()), 'opcode and key controls passed')
    check_cleanup(image, rows)
    require(rows[0]['helpers']['0x25119a0']['status'] == 'fixed bytes equal', 'asset field')
    require(rows[2]['helpers']['0x45a6bc0']['status'] == 'fixed bytes equal', 'order type field')
    require(rows[1]['helpers']['0x2514470']['status'] == 'fixed bytes equal', 'asset field')
    require(rows[3]['helpers']['0x45a6f20']['status'] == 'fixed bytes equal', 'order type field')


def register(image, records):
    from byte_windows_io import replace_windows
    R.REL = HERE.relative_to(ROOT).as_posix()
    require(R.reused(records) == REUSE, 'reuse accounting')
    require(R.register(image, records) == (4, 4382), 'overlap')
    # Same serializer, different inlining in two callees. Preserve the reuse flag.
    windows = {}
    for w in json.loads(R.SHARD.read_text(encoding="utf-8"))['windows']:
        if w['start'] in PATHS:
            require(w['evidence'] == R.REL + '/comparison.json', 'owner')
            w['label'] = 'Order as OrderWireSerde in serde Content' + (
                ' (reused text, different AssetWire and OrderTypeWire helpers)' if w['start'] in REUSE else '')
            windows[w['id']] = w
    pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for file in ('comparison.json', 'bodies.bin'):
        pins[R.REL + '/' + file] = R.digest((HERE / file).read_bytes())
    replace_windows(ROOT, windows, pins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--control', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    doc = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    x = (HERE / 'bodies.bin').read_bytes()
    if args.build:
        build(args.build)
        rebuilt, body = collect(image, args.build)
        require(body == x and M.stable(rebuilt) == M.stable(doc), 'clean build')
    if args.control:
        build(args.control, True)
        funcs, _, names = functions(args.control)
        require(sorted(len(funcs[n][0]) for n in names) == [1029, 1042], 'plain u32')
    check(image, doc, x)
    if args.register:
        register(image, doc['records'])


if __name__ == '__main__':
    main()
