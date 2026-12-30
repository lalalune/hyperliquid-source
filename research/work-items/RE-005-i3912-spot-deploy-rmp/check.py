"""RE-005 / #3912. Compare two tagged SpotDeployAction writers without running either ELF."""
import argparse
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REF = 'RE-010-alt-action-serializers'
PKG = Path('src/node115-alt-trading-action-serialize')
HARNESS = Path('research/work-items') / REF / 'harness'
TARGETS = {0x5386ff0: (0x4d84400, 0x51180b0, 0x51267b0, 0x50b3480),
           0x5388950: (0x4d86d80, 0x51183e0, 0x5127ef0, 0x50b3600)}


def load(packet, script):
    spec = importlib.util.spec_from_file_location(packet, HERE.parent / packet / script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = load(REF, 'rebuild.py')
require = R.require


def evidence(image, start, fn):
    name, body, fields = fn
    caller, variant, newtype, end = TARGETS[start]
    site = caller + 0x9fa
    require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == start, 'caller')
    require(image.ends[start] == start + len(body) and len(body) == 6483, 'FDE')
    result = R.compare(body, image.body(start), [f for f, _ in fields])
    require(result['relocation_qualified'], 'fixed bytes')
    dests = []
    for f, w in fields:
        require(f['kind'] in (2, 4, 9) and f['addend'] == -4, 'unexpected relocation')
        require(R.refers(image, start, f['offset'], w) is not False, 'literal or table')
        dests.append(image.operand(start, f['offset']))
    counts = Counter(dests)
    for dst, count in [(variant, 15), (newtype, 1), (end, 1), (0x50ba9f0, 11),
                       (0x50ae220, 1), (0x50ebe40, 1), (0x50f0be0, 12), (0x53d9ea0, 16)]:
        require(counts[dst] == count, f'call count {dst:#x}')
    require(sum(w[0] == 'table' and len(w[1]) == 16 for _, w in fields) == 1, 'dispatch')
    require(sum(w[0] == 'bytes' and bytes.fromhex(w[1]) == b'SpotDeployAction'
                for _, w in fields) == 16, 'type name')
    return dict(caller=caller, call_site=site, destinations=dests, target_sha256=R.digest(image.body(start)),
                comparison=result)


def controls(image, start, fn):
    name, body, fields = fn
    def rejected(candidate):
        try:
            evidence(image, start, candidate)
        except ValueError:
            return
        raise AssertionError('accepted damaged candidate')
    rejected((name, body[:-1], fields))
    rejected((name, bytes([body[0] ^ 1]) + body[1:], fields))
    for index, (f, w) in enumerate(fields):
        if w[0] == 'table':
            for slot in range(16):
                altered = list(w[1])
                altered[slot] += 1
                rejected((name, body, fields[:index] + [(f, ('table', altered))] + fields[index + 1:]))
    print('rejected short extent, changed opcode and all 16 individual table corruptions')


def prepare(tree, bare):
    """Keep the historic RE-010 crate and all its evidence untouched."""
    shutil.copytree(ROOT / PKG, tree / PKG, ignore=shutil.ignore_patterns('target'))
    shutil.copytree(ROOT / HARNESS, tree / HARNESS, ignore=shutil.ignore_patterns('target'))
    for src in (ROOT / 'src').iterdir():
        if src.is_dir() and src.name != PKG.name:
            (tree / 'src' / src.name).symlink_to(src)
    itoa = Path('research/work-items/RE-012-node115-tuple-line-writers')
    (tree / itoa).symlink_to(ROOT / itoa)
    subprocess.run(['patch', '-p1', '-i', str(HERE / 'candidate.patch')], cwd=tree, check=True)
    if bare:
        for name in ('deploy.rs', 'lib.rs'):
            shutil.copyfile(ROOT / PKG / 'src' / name, tree / PKG / 'src' / name)


def compile_objects(tree, target):
    require(not target.exists(), 'use a fresh build directory')
    env = dict(os.environ, CARGO_BUILD_JOBS='5', RUSTFLAGS='-C save-temps',
               CARGO_TARGET_DIR=str(target.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--target', R.TRIPLE, '--manifest-path', str(tree / HARNESS / 'Cargo.toml')],
                   env=env, check=True)


def unwind(image, obj, name, start):
    E = load('RE-005-node115-error-drop-glue', 'check.py')
    size = image.ends[start] - start
    # In ET_REL both candidate symbols start at section offset zero. Require
    # all same-sized FDE rows in this object to agree, not just one of them.
    rows = E.fde_rows(E.sh('readelf', '-wF', str(obj)), 0, size)
    match = 'pc=%016x..%016x' % (start, start + size)
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        block = []
        copying = False
        for line in proc.stdout:
            if match in line:
                copying = True
            if copying:
                block.append(line)
                copying = bool(line.strip())
        require(proc.wait() == 0, 'frame read')
    target, = E.fde_rows(''.join(block), start, start + size)
    require(rows and all(row == target for row in rows), 'CFI rows')
    print(hex(start), len(target) - 1, 'equal CFI rows')
    print(E.lsda(str(obj), name, start))


def extract(image, target):
    funcs, objects, shared = {}, {}, {}
    for path in sorted((target / R.TRIPLE / 'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        found, data = R.read_object(path)
        shared.update(data)
        for name, body, fields in found:
            funcs[name] = body, fields
            objects[name] = path

    def resolve(symbol):
        body, fields = funcs[symbol]
        return (symbol, body, [(f, shared.get(w[1], w) if f['kind'] == 2 and w[0] == 'symbol' else w)
                               for f, w in fields])

    writers = [n for n in funcs if '..SpotDeployAction$GT$9serialize17h' in n]
    print('SpotDeployAction symbol sizes', sorted(len(funcs[n][0]) for n in writers))
    selected = {}
    for name in writers:
        fn = resolve(name)
        if len(fn[1]) != 6483:
            continue
        variants = {w[1] for _, w in fn[2] if w[0] == 'symbol' and 'serialize_struct_variant' in w[1]}
        variant, = variants
        # Distinguish writer instances by the two nested write_str destinations.
        strings = [w[1] for _, w in funcs[variant][1] if w[0] == 'symbol' and 'write_str17h' in w[1]]
        require(len(strings) == 2, 'two string calls')
        start = 0x5388950 if strings[0] == strings[1] else 0x5386ff0
        sites = (0x5118157, 0x511819a) if start == 0x5386ff0 else (0x5118477, 0x51184b7)
        require(all(image.at(pc, 1) == b'\xe8' for pc in sites), 'write_str sites')
        pair = [image.operand(pc, 1) for pc in sites]
        require(pair == ([0x57cf860, 0x57cf5d0] if start == 0x5386ff0 else [0x57cf5d0] * 2),
                'nested string calls')
        require(start not in selected, 'ambiguous instance')
        selected[start] = fn, 'literals'
        print(hex(start), name, 'write_str sizes', [len(funcs[s][0]) for s in strings])
        unwind(image, objects[name], name, start)
    require(set(selected) == set(TARGETS), 'expected two distinct symbols')
    records, data = R.records(image, selected, b'')
    for rec in records:
        start = rec['start']
        fn, _ = selected[start]
        rec['instance'] = fn[0]
        rec.update(evidence(image, start, fn))
        # Record mismatched helper bodies as well as matches. No child is registered.
        children = {}
        for dst, (field, what) in zip(rec['destinations'], fn[2]):
            if what[0] != 'symbol':
                continue
            symbol = what[1]
            key = hex(dst)
            if key in children:
                require(children[key]['symbol'] == symbol, 'inconsistent alias')
                continue
            row = children[key] = dict(symbol=symbol, kind=field['kind'])
            if dst not in image.ends or symbol not in funcs:
                row['status'] = 'GOT or external'
                continue
            _, x, fields = resolve(symbol)
            t = image.body(dst)
            row.update(target_size=len(t), source_size=len(x), source_sha256=R.digest(x))
            if len(x) != len(t):
                row['status'] = 'extent mismatch'
                continue
            diff = R.compare(x, t, [f for f, _ in fields])['non_relocation_difference_offsets']
            row['fixed_differences'] = diff
            row['status'] = 'different' if diff else 'fixed bytes equal'
            if dst in (0x50ba9f0, 0x50ae220):
                require(not diff, 'token or spec helper')
                require(all(R.refers(image, dst, f['offset'], w) is not False for f, w in fields),
                        'helper literals')
                row['operands'] = [[f, w, image.operand(dst, f['offset'])] for f, w in fields]
        rec['helpers'] = children
        print(hex(start), Counter(x['status'] for x in children.values()))
    return dict(target_sha256=R.SHA, records=records), data


def stable(document):
    """Cargo hashes the absolute paths into instantiation names. Keep all bytes and edges."""
    result = json.loads(json.dumps(document))
    for rec in result['records']:
        rec['instance'] = R.short(rec['instance'])
        for helper in rec['helpers'].values():
            helper['symbol'] = R.short(helper['symbol'])
            for _, what, _ in helper.get('operands', []):
                if what[0] == 'symbol':
                    what[1] = R.short(what[1])
    return result


def replay(image, document, data):
    require(document['target_sha256'] == R.SHA, 'digest')
    records = document['records']
    require([r['start'] for r in records] == list(TARGETS), 'writer set')
    require(len({r['instance'] for r in records}) == 2, 'distinct object symbols')
    print(R.measure(image, records, data))
    for rec in records:
        start = rec['start']
        fn = (rec['instance'], data, list(zip(rec['relocations'], rec['refers'])))
        for key, value in evidence(image, start, fn).items():
            require(value == rec[key], key)
        controls(image, start, fn)
        for addr in (0x50ba9f0, 0x50ae220):
            helper = rec['helpers'][hex(addr)]
            require(helper['status'] == 'fixed bytes equal', 'helper comparison')
            for f, w, dest in helper['operands']:
                require(image.operand(addr, f['offset']) == dest and
                        R.refers(image, addr, f['offset'], w) is not False, 'child operand')
        require(image.operand(0x50ae220, 35) == 0x5a29e90 and
                image.at(image.operand(0x50ae220, 131), 11) == b'Unvalidated', 'spec wrapper')
        print(hex(start), rec['comparison']['raw_equal_bytes'], 'raw, 5803 fixed, 170 relocations')


def register(image, records):
    from byte_windows_io import replace_windows
    # RE-010 writes only fp-action-wire. Keep the complete symbol names for
    # its reuse check, since its records() strips instantiation hashes.
    R.REL = HERE.relative_to(ROOT).as_posix()
    rows = [dict(rec, symbol=rec['instance']) for rec in records]
    require(R.register(image, rows) == (2, 12966), 'overlap or withdrawal')
    pins = {R.REL + '/' + f: R.digest((HERE / f).read_bytes()) for f in ('bodies.bin', 'comparison.json')}
    existing = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    replace_windows(ROOT, {}, existing | pins)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, help='fresh Cargo output under work/')
    parser.add_argument('--bare', action='store_true', help='negative control for the spec wrapper')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    document = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    data = (HERE / 'bodies.bin').read_bytes()
    print(REF, R.SHA)
    if args.build:
        tree = ROOT / 'work/mod'
        require(not tree.exists(), 'work/mod must be free for the disposable source tree')
        tree.mkdir()
        try:
            prepare(tree, args.bare)
            compile_objects(tree, args.build)
            if args.bare:
                exe = args.build / R.TRIPLE / 'release/alt-action-harness'
                lines = subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
                sizes = sorted(int(l.split()[1], 16) for l in lines if '..SpotDeployAction$GT$9serialize17h' in l)
                print('bare spec sizes', sizes)
                require(sizes and 6483 not in sizes, 'bare control')
                return
            found, rebuilt = extract(image, args.build)
            require(rebuilt == data and stable(found) == stable(document), 'clean rebuild differs')
        finally:
            if tree.is_dir():
                shutil.rmtree(tree)
    replay(image, document, data)
    if args.register:
        register(image, document['records'])


if __name__ == '__main__':
    main()
