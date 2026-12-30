"""RE-005 #3912. JSON siblings of the two SpotDeployAction MessagePack writers."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = ROOT / 'research/work-items/RE-005-i3912-spot-deploy-rmp'
spec = importlib.util.spec_from_file_location('spot_rmp', PACKET / 'check.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
R, require = M.R, M.require
TARGETS = {
    0x53855a0: (0x4d8a02a, 0x92235c, 0x5127400, 0x5117e90, 0x50b3370),
    0x538a2b0: (0x4d8272a, 0x92241c, 0x511f7e0, 0x5118670, 0x50b3130),
}


def build(out, compact):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        tree = Path(tmp)
        M.prepare(tree, False)
        if compact:
            path = tree / M.HARNESS / 'src/main.rs'
            src = path.read_text(encoding="utf-8")
            require(src.count('serde_json::to_vec_pretty(a)') == 1, 'harness')
            path.write_text(src.replace('serde_json::to_vec_pretty(a)', 'serde_json::to_vec(a)'), encoding="utf-8")
        M.compile_objects(tree, out)


def inspect(image, directory, start):
    objects, funcs, data = {}, {}, {}
    for path in sorted((directory / R.TRIPLE / 'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        found, shared = R.read_object(path)
        data.update(shared)
        for n, x, f in found:
            objects[n], funcs[n] = path, (x, f)
    name, = [n for n, (x, _) in funcs.items() if '..SpotDeployAction$GT$9serialize17h' in n and len(x) == 6729]
    M.unwind(image, objects[name], name, start)
    body, fields = funcs[name]
    fields = [(f, data.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w) for f, w in fields]
    helpers = {}
    for f, w in fields:
        if w[0] != 'symbol':
            continue
        dst = image.operand(start, f['offset'])
        key = hex(dst)
        if key in helpers:
            require(helpers[key]['symbol'] == w[1], 'alias')
            continue
        h = helpers[key] = dict(symbol=w[1])
        if dst not in image.ends or w[1] not in funcs:
            h['status'] = 'external or GOT'
            continue
        child, rel = funcs[w[1]]
        target = image.body(dst)
        h.update(target_size=len(target), source_size=len(child), source_sha256=R.digest(child))
        h['status'] = 'extent mismatch'
        if len(child) == len(target):
            diff = R.compare(child, target, [r for r, _ in rel])['non_relocation_difference_offsets']
            h.update(status='different' if diff else 'fixed bytes equal', differences=diff)
    formatter = 'CompactFormatter' if start == 0x53855a0 else 'PrettyFormatter'
    require(formatter in helpers['0x53d9ac0']['symbol'], 'formatter type')
    for dst in TARGETS[start][2:]:
        require(helpers[hex(dst)]['status'] == 'fixed bytes equal', f'wrong formatter at {dst:#x}')
    return (name, body, fields), helpers


def collect(image, dirs):
    writers, children = {}, {}
    for start, directory in zip(TARGETS, dirs):
        fn, children[start] = inspect(image, directory, start)
        writers[start] = fn, 'literals'
    records, data = R.records(image, writers, b'')
    for r in records:
        start = r['start']
        _, body, fields = writers[start][0]
        r.update(instance=writers[start][0][0], helpers=children[start],
                 destinations=[image.operand(start, f['offset']) for f, _ in fields],
                 comparison=R.compare(body, image.body(start), r['relocations']))
    return dict(target_sha256=R.SHA, records=records), data


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA, 'digest')
    records = doc['records']
    require([r['start'] for r in records] == list(TARGETS), 'targets')
    require(len(set(r['instance'] for r in records)) == 2, 'instances')
    print(R.measure(image, records, data))
    for r in records:
        start = r['start']
        site, table, newtype, variant, end = TARGETS[start]
        require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == start, 'dispatch caller')
        dests = [image.operand(start, f['offset']) for f in r['relocations']]
        require(dests == r['destinations'], 'destinations')
        for dst, n in [(variant, 15), (newtype, 1), (end, 1), (0x50ba9f0, 11), (0x50ac1e0, 1)]:
            require(dests.count(dst) == n, hex(dst))
        require(len(data) == len(image.body(start)) == 6729, 'extent')
        require(R.compare(data, image.body(start), r['relocations']) == r['comparison'], 'raw differences')
        require(not R.compare(bytes([data[0] ^ 1]) + data[1:], image.body(start),
                              r['relocations'])['relocation_qualified'], 'opcode control')
        (field, (_, slots)), = [(f, w) for f, w in zip(r['relocations'], r['refers']) if w[0] == 'table']
        require(len(slots) == 16 and image.operand(start, field['offset']) == table, 'table')
        for i in range(16):
            bad = slots.copy()
            bad[i] ^= 1
            require(not R.refers(image, start, field['offset'], ('table', bad)), 'table control')
        for other, values in TARGETS.items():
            if other != start:
                require(all(x not in dests for x in values[2:]), 'wrong formatter calls')
        require('CompactFormatter' in r['helpers']['0x53d9ac0']['symbol'] if start == 0x53855a0
                else 'PrettyFormatter' in r['helpers']['0x53d9ac0']['symbol'], 'formatter')
        print(hex(start), r['comparison']['raw_equal_bytes'], 'raw,', len(dests), 'fields',
              M.Counter(f['kind'] for f in r['relocations']))
        print(M.Counter(h['status'] for h in r['helpers'].values()), 'opcode and 16 table controls passed')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    doc = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    data = (HERE / 'bodies.bin').read_bytes()
    if args.build:
        dirs = [args.build / 'compact', args.build / 'pretty']
        build(dirs[0], True)
        build(dirs[1], False)
        actual, compiled = collect(image, dirs)
        require(compiled == data and M.stable(actual) == M.stable(doc), 'rebuild')
    check(image, doc, data)
    if args.register:
        from byte_windows_io import replace_windows
        R.REL = HERE.relative_to(ROOT).as_posix()
        rows = [dict(r, symbol=r['instance']) for r in doc['records']]
        require(R.register(image, rows) == (2, 13458), 'window count')
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
        for f in ('bodies.bin', 'comparison.json'):
            pins[R.REL + '/' + f] = R.digest((HERE / f).read_bytes())
        replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    main()
