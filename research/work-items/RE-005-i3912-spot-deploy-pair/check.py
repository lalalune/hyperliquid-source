"""RE-005 #3912. Compare seven tag-27 writers and their token-pair paths."""
import argparse
from collections import Counter
import importlib.util
import json
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('spot_json', HERE.parent / 'RE-005-i3912-spot-deploy-json/check.py')
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)
M, R, require = J.M, J.R, J.require

# Dispatcher, table, newtype, struct variant, end. See action-enum-calls/operands.tsv.
PRETTY, NAMED, OWNED = 0x3b57270, 0x3b58cc0, 0x3b5a630
VALUE_NAMED, VALUE_PRETTY, VALUE_COMPACT, VALUE_OWNED = 0x28c66b0, 0x28c8010, 0x28c9a60, 0x28cb4b0
JSON = {PRETTY, VALUE_PRETTY, VALUE_COMPACT}
TARGETS = {
    VALUE_NAMED: (0x2bce570, 0x5fbf14, 0x2617820, 0x2612010, 0x25cd4c0),
    VALUE_PRETTY: (0x2bc95f0, 0x5fbf54, 0x26249f0, 0x2612340, 0x25cd640),
    VALUE_COMPACT: (0x2bd0ef0, 0x5fbf94, 0x26259b0, 0x2611df0, 0x25cd230),
    VALUE_OWNED: (0x2bcbbf0, 0x5fbfd4, 0x261e380, 0x26125a0, 0x25cd340),
    PRETTY: (0x36aef70, 0x7adf0c, 0x472c020, 0x471d200, 0x467e840),
    NAMED: (0x36b1600, 0x7adf4c, 0x4728160, 0x471cf80, 0x467e6c0),
    OWNED: (0x36b3f80, 0x7adf8c, 0x4725cb0, 0x471d460, 0x467ea80),
}
STRINGS = {
    VALUE_NAMED: ((0x26120c9, 0x25e8750), (0x2612141, 0x25e8bf0)),
    VALUE_OWNED: ((0x2612637, 0x25e8bf0), (0x2612684, 0x25e8bf0)),
    NAMED: ((0x471d01a, 0x41c6110), (0x471d073, 0x41c6610)),
    OWNED: ((0x471d4f7, 0x41c6610), (0x471d537, 0x41c6610)),
}


def read_build(directory):
    funcs, objects, shared = {}, {}, {}
    for path in sorted((directory / R.TRIPLE / 'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        found, data = R.read_object(path)
        shared.update(data)
        for n, body, fields in found:
            funcs[n] = body, fields
            objects[n] = path
    for n, (body, fields) in funcs.items():
        funcs[n] = body, [(f, shared.get(w[1], w) if f['kind'] == 2 and w[0] == 'symbol' else w)
                          for f, w in fields]
    return funcs, objects


def children(image, start, fields, funcs):
    out = {}
    for f, w in fields:
        if w[0] != 'symbol':
            continue
        dest = image.operand(start, f['offset'])
        key, symbol = hex(dest), w[1]
        if key in out:
            require(out[key]['symbol'] == symbol, 'inconsistent helper alias')
            continue
        row = out[key] = dict(symbol=symbol, kind=f['kind'])
        if dest not in image.ends or symbol not in funcs:
            row['status'] = 'external or GOT'
            continue
        x, rel = funcs[symbol]
        t = image.body(dest)
        row.update(target_size=len(t), target_sha256=R.digest(t),
                   source_size=len(x), source_sha256=R.digest(x))
        if len(x) != len(t):
            row['status'] = 'extent mismatch'
            continue
        diff = R.compare(x, t, [r for r, _ in rel])['non_relocation_difference_offsets']
        row.update(status='different' if diff else 'fixed bytes equal', differences=diff)
        if not diff:
            row['operands'] = [[r, what, image.operand(dest, r['offset'])] for r, what in rel]
    return out


def group(image, directory, targets):
    funcs, objects = read_build(directory)
    selected, nested = {}, {}
    for name, (body, fields) in funcs.items():
        if '..SpotDeployAction$GT$9serialize17h' not in name:
            continue
        variant, = {w[1] for _, w in fields if w[0] == 'symbol' and 'serialize_struct_variant' in w[1]}
        calls = [w[1] for _, w in funcs[variant][1] if w[0] == 'symbol' and 'write_str17h' in w[1]]
        if not calls:
            start = targets[0]
        else:
            if len(targets) == 1:
                continue
            require(len(calls) == 2, 'string calls')
            start = targets[2] if calls[0] == calls[1] else targets[1]
            nested[start] = [len(funcs[s][0]) for s in calls]
        require(start not in selected, 'duplicate assignment')
        selected[start] = (name, body, fields), 'literals'
        M.unwind(image, objects[name], name, start)
    require(set(selected) == set(targets), 'writer set')
    return selected, nested, {a: children(image, a, fn[2], funcs) for a, (fn, _) in selected.items()}


def collect(image, base):
    selected, nested, helpers = {}, {}, {}
    for sub, targets in [('pointer', [PRETTY, NAMED, OWNED]),
                         ('value', [VALUE_PRETTY, VALUE_NAMED, VALUE_OWNED]),
                         ('compact', [VALUE_COMPACT])]:
        writers, sizes, rows = group(image, base / sub, targets)
        selected.update(writers)
        nested.update(sizes)
        helpers.update(rows)
    records, data = R.records(image, selected, b'')
    for rec in records:
        start = rec['start']
        (name, body, fields), _ = selected[start]
        rec.update(instance=name, helpers=helpers[start],
                   string_sizes=nested.get(start, []), target_sha256=R.digest(image.body(start)),
                   destinations=[image.operand(start, f['offset']) for f, _ in fields],
                   comparison=R.compare(body, image.body(start), rec['relocations']))
    return dict(target_sha256=R.SHA, records=records), data


BASE = '061ef8a056ddf9a15b0b30efd6130d8d4bc069c4'


def prepare(tree, patch=True):
    # Main now contains the spec change. Start from the actual pre-change inputs.
    archive = subprocess.check_output(['git', 'archive', BASE, str(M.PKG), str(M.HARNESS)], cwd=ROOT)
    subprocess.run(['tar', '-xf', '-', '-C', str(tree)], input=archive, check=True)
    for src in (ROOT / 'src').iterdir():
        if src.is_dir() and src.name != M.PKG.name:
            (tree / 'src' / src.name).symlink_to(src)
    itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
    (tree / itoa).symlink_to(ROOT / itoa)
    if patch:
        subprocess.run(['patch', '-p1', '-i', str(M.HERE / 'candidate.patch')], cwd=tree, check=True)


def build_value(directory, compact=False, probe=True):
    import shutil
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        tree = Path(tmp)
        prepare(tree)
        # Keep Unvalidated<TokenSpec>, but put Token back in vote_global.
        for name in ('vote_global.rs', 'payloads.rs'):
            shutil.copyfile(ROOT / M.PKG / 'src' / name, tree / M.PKG / 'src' / name)
        path = tree / M.HARNESS / 'src/main.rs'
        src = path.read_text(encoding="utf-8")
        if probe:
            main = 'pub fn main() {'
            require(src.count(main) == 1, 'main')
            src = src.replace(main, main + '\n    black_box(probe as fn(&Probe));')
            src += (HERE / 'probe.rs').read_text(encoding="utf-8")
        if compact:
            src = src.replace('serde_json::to_vec_pretty(', 'serde_json::to_vec(')
        path.write_text(src, encoding="utf-8")
        M.compile_objects(tree, directory)


def build(base):
    require(not base.exists(), 'fresh output required')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        prepare(Path(tmp))
        M.compile_objects(Path(tmp), base / 'pointer')
    build_value(base / 'value')
    build_value(base / 'compact', compact=True)


def control(directory):
    funcs, _ = read_build(directory)
    sizes = sorted(len(x) for n, (x, _) in funcs.items() if '..SpotDeployAction$GT$9serialize17h' in n)
    print('single name, token by value', sizes)
    require(sizes == [6472, 6472, 6713], 'single-name control')


def direct(image, site, dest):
    require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == dest, hex(site))


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA, 'digest')
    rows = doc['records']
    require([r['start'] for r in rows] == list(TARGETS), 'targets')
    print(R.SHA, R.measure(image, rows, data))
    for r in rows:
        a = r['start']
        caller, table, newtype, variant, end = TARGETS[a]
        site = caller + (2346 if a in JSON else 2554)
        direct(image, site, a)
        require(site + 5 <= image.ends[caller], 'caller extent')
        body = image.body(a)
        size = 6729 if a in JSON else 6483
        off = r['source_offset']
        x = data[off:off + size]
        require(len(x) == len(body) == size and R.digest(body) == r['target_sha256'], 'body')
        fields = r['relocations']
        require(all(f['kind'] in (2, 4, 9) and f['addend'] == -4 for f in fields), 'mask')
        require(R.compare(x, body, fields) == r['comparison'], 'raw comparison')
        require(not R.compare(bytes([x[0] ^ 1]) + x[1:], body, fields)['relocation_qualified'], 'opcode')
        try:
            R.compare(x[:-1], body, fields)
        except ValueError:
            pass
        else:
            raise AssertionError('short body accepted')
        dests = [image.operand(a, f['offset']) for f in fields]
        require(dests == r['destinations'], 'destination drift')
        by_value = a < PRETTY
        token = 0x25d4db0 if by_value else 0x469a670
        for dst, count in ((variant, 15), (newtype, 1), (end, 1), (token, 11)):
            require(dests.count(dst) == count, hex(dst))
        helpers = r['helpers']
        require(helpers[hex(token)]['status'] == 'fixed bytes equal', 'token')
        for f, w, d in zip(fields, r['refers'], dests):
            if w[0] == 'symbol':
                require(R.short(helpers[hex(d)]['symbol']) == w[1], 'helper assignment')
        for key, h in helpers.items():
            dst = int(key, 16)
            if 'target_sha256' in h:
                require(R.digest(image.body(dst)) == h['target_sha256'], 'helper digest')
            for f, w, d in h.get('operands', []):
                require(image.operand(dst, f['offset']) == d and
                        R.refers(image, dst, f['offset'], w) is not False, 'helper operand')
        literals = [bytes.fromhex(v) for kind, v in r['refers'] if kind == 'bytes']
        require(literals.count(b'SpotDeployAction') == 16 and
                literals.count(b'SideMap') == int(by_value), 'names')
        if by_value:
            pair, sites = ((0x250b860, [0x250b8b3, 0x250b917]) if a in JSON
                           else (0x2506f40, [0x2506f95, 0x2507025]))
            require(dests.count(pair) == 1 and 'serialize_newtype_struct' in helpers[hex(pair)]['symbol'],
                    'pair serializer')
            for pc in sites:
                direct(image, pc, token)
        if a in JSON:
            formatter = 'CompactFormatter' if a == VALUE_COMPACT else 'PrettyFormatter'
            drop = 0x2930150 if by_value else 0x3b60b60
            require(formatter in helpers[hex(drop)]['symbol'], 'formatter')
            sizes = [len(image.body(d)) for d in (newtype, variant, end)]
            require(sizes == ([566, 538, 267] if a == VALUE_COMPACT else [869, 595, 568]), 'JSON helpers')
        else:
            for pc, dest in STRINGS[a]:
                direct(image, pc, dest)
            first, second = r['string_sizes']
            require((first == second) == (STRINGS[a][0][1] == STRINGS[a][1][1]), 'writer assignment')
        (field, (_, slots)), = [(f, w) for f, w in zip(fields, r['refers']) if w[0] == 'table']
        require(len(slots) == 16 and image.operand(a, field['offset']) == table, 'table')
        for i in range(16):
            bad = slots.copy()
            bad[i] ^= 1
            require(not R.refers(image, a, field['offset'], ('table', bad)), 'table control')
        other = next(t for t in rows if (t['start'] < PRETTY) != by_value and t['end'] - t['start'] == size)
        pos = other['source_offset']
        require(not R.compare(data[pos:pos + size], body, other['relocations'])['relocation_qualified'],
                'wrong token convention accepted')
        print(hex(site), '->', hex(a), hex(r['end']), r['comparison']['raw_equal_bytes'], 'raw,',
              size - 4 * len(fields), 'fixed,', Counter(f['kind'] for f in fields))
        print(Counter(h['status'] for h in helpers.values()),
              'rejected short body, opcode, 16 table mutations and opposite token ABI')


def compare_prior(rows):
    path = (R.HERE / 'comparison.json').relative_to(ROOT)
    prior = json.loads(subprocess.check_output(['git', 'show', f'0f0dcad246:{path}'], cwd=ROOT))
    for row in rows:
        a = row['start']
        old, = [t for t in prior['records'] if t['start'] == a]
        require(all(row[k] == old[k] for k in ('source_body_sha256', 'relocations', 'end')), 'prior text')
        changed = []
        for f, w, v in zip(row['relocations'], row['refers'], old['refers'], strict=True):
            if w == v:
                continue
            require('CompactFormatter' in w[1] and 'PrettyFormatter' in v[1], 'unexpected change')
            changed.append(f['offset'])
        require(bool(changed) == (a == VALUE_COMPACT), 'formatter difference')
        print(hex(a), 'same text and RELA as 0f0dcad246, formatter symbol differences', changed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, help='fresh directory under work/')
    parser.add_argument('--control', type=Path, help='fresh single-name build')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    doc = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    data = (HERE / 'bodies.bin').read_bytes()
    if args.build:
        build(args.build)
        rebuilt, text = collect(image, args.build)
        require(text == data and M.stable(rebuilt) == M.stable(doc), 'clean build drift')
    if args.control:
        build_value(args.control, probe=False)
        control(args.control)
    check(image, doc, data)
    compare_prior(doc['records'])


if __name__ == '__main__':
    main()
