#!/usr/bin/env python3
"""The 28 transport functions that read the build mode text, compiled in one program with its matched initializer (#115).

No option: judge records.json against #115 again, no compiler. --rebuild compiles the nine programs twice, each time offline with an
empty CARGO_HOME, and requires records.json. --write stores the result. --self-test checks that every control is rejected.
Nothing captured or built is run. CLOSURE_JOBS is the number of cargo jobs per build.
"""
import argparse
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
import copy
import importlib.util
import json
import multiprocessing
from pathlib import Path
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI, ITEMS = ROOT / 'research/work-items', 'research/work-items/'
T = 'RE-006-node115-transport-4of4-dec24-'


def load(packet):
    path = WI / packet
    spec = importlib.util.spec_from_file_location(packet.replace('-', '_'), path / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path))
    spec.loader.exec_module(module)
    return module


content, positions = load(T + 'operand-content'), load(T + 'source-positions')
closure, audit_node = positions.closure, content.audit_node
SHA256, CELL, INITIALIZER = content.SHA256, 0x64f01c0, 0x1568de0
MATCHED = WI / (T + 'build-mode-initializer') / 'harness/base'
WAVE2, TIMED = 'RE-012-i3911-transport-limited-decode-wave2', 'RE-012-node115-timed-decode'
LIMITED = 'RE-012-node115-transport-limited-decode'
# program: (its crate, more packets whose #[path] goes up from their folder, {window: number of operands to the cell})
PROGRAMS = {
    'shared-encode': (T + 'data-wave3/harness/shared-encode', (), dict.fromkeys((
        0x2700cc0, 0x2701050, 0x27013e0, 0x2701770, 0x5860f30, 0x58610b0, 0x5861230, 0x58613b0, 0x5861530, 0x58616b0, 0x5861830,
        0x58619b0, 0x5861b30, 0x5861cb0), 1)),
    'timed-decode': (T + 'raw-equal-wave5/harness/timed-decode', (TIMED,), dict.fromkeys((
        0x58606f0, 0x5860830, 0x5860970, 0x5860a90, 0x5860bb0, 0x5860cd0, 0x5860e10), 1)),
    'abci-decode': (T + 'raw-equal-wave4/harness/abci-decode', (), {0x26fe940: 1}),
    'consensus-decode': (T + 'raw-equal-wave4/harness/consensus-decode', (), {0x27005e0: 1}),
    'evm-decode': ('RE-012-node115-transport-evm-decode', (), {0x26ff830: 1}),
    'limited-decode': (WAVE2, (), {0x26ff210: 1}),
    'greeting-decode': (LIMITED, ('RE-012-node115-transport-greeting-decode',), {0x2700010: 1}),
    'tracker': ('RE-012-i3911-rate-buckets-tracker-load-477dea0/harness', (), {0x477dea0: 3}),
    'rate-reload': (T + 'data-wave3/harness/rate-reload', (), {0x57d32a0: 1}),
}
HOME = {start: name for name, (_, _, windows) in PROGRAMS.items() for start in windows}
ALLOCATOR = '#[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n\n'
JEMALLOC = {'tikv-jemalloc-sys': ITEMS + 'RE-012-node115-tcp-write-polls/sys',
            'tikv-jemallocator': 'src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replace(path, old, new):
    text = path.read_text()
    require(text.count(old) == 1, f'{path.name}: {old!r} is there {text.count(old)} times')
    path.write_text(text.replace(old, new))


def redirect(root, crate):
    """node115-base takes the text from the crate of the build-mode packet, which keeps its five units."""
    shutil.copytree(MATCHED, root / 'src/argument-text')
    replace(root / 'src/argument-text/Cargo.toml', 'name = "base"', 'name = "argument-text"')
    base = root / 'src/node115-base'
    source = (base / 'src/build_mode.rs').read_text()
    at = source.index('// #115 0x64f01c0.')
    require('pub enum BuildMode' in source[:at] and 'static ARGUMENTS' in source[at:], 'build_mode.rs has another layout')
    (base / 'src/build_mode.rs').write_text(source[:at] + 'pub use argument_text::build_mode::cached_arguments;\n')
    replace(base / 'Cargo.toml', '\n[dependencies]\n', '\n[dependencies]\nargument-text = { path = "../argument-text" }\n')
    manifest = crate / 'Cargo.toml'
    manifest.write_text(manifest.read_text().rstrip() + '\n\n[profile.release.package.argument-text]\ncodegen-units = 5\n')


def patches(root):
    """The vendored crates that `shared-encode` names, for the two crates whose manifest leaves them out."""
    text = (WI / PROGRAMS['shared-encode'][0] / 'Cargo.toml').read_text().split('[patch.crates-io]\n')[1]
    return text.replace('../../../../../src', str(root / 'src')).replace('../../../RE-', str(root / ITEMS) + '/RE-')


def allocator(root, main, anchor):
    """The node has jemalloc; without it the initializer calls another allocator."""
    replace(root / ITEMS / main, anchor, ALLOCATOR + anchor)


def compile_program(name, out, home):
    folder, more, _ = PROGRAMS[name]
    root, env = out / 'mirror', closure.environment(home)
    crate = root / ITEMS / folder
    manifest = crate / 'Cargo.toml'
    positions.mirror(root, {folder.split('/')[0], 'node115-base', *more})
    redirect(root, crate)
    options, env['RUSTFLAGS'] = ['--target', closure.TRIPLE], '-Csave-temps -Clinker=true'
    if name == 'evm-decode':  # as in the operand-content packet: a --target changes the crate hashes and with them the units
        options, env['RUSTFLAGS'], env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = [], '-Csave-temps', '10'
    if name == 'timed-decode':
        allocator(root, TIMED + '/harness/src/main.rs', 'mod typed;\n')
        replace(manifest, '\n[patch.crates-io]\n', '\n[patch.crates-io]\n' + ''.join(
            f'{k} = {{ path = "{root / v}" }}\n' for k, v in JEMALLOC.items()))
    if name == 'limited-decode':
        allocator(root, WAVE2 + '/src/main.rs', 'use bincode_fork::DecodeError;\n')
        options += ['--features', 's1568']
    if name in ('timed-decode', 'limited-decode'):
        replace(manifest, '\n[dependencies]\n', '\n[dependencies]\ntikv-jemallocator = "=0.6.0"\n')
    if name in ('limited-decode', 'greeting-decode'):
        manifest.write_text(manifest.read_text() + '\n[patch.crates-io]\n' + patches(root))
    # One package is new, so the lock file changes; it must still name no registry.
    closure.run(['cargo', '+1.95.0', 'build', f'-j{closure.JOBS}', '--offline', '--release', *options, '--manifest-path', manifest],
                dict(env, CARGO_TARGET_DIR=str(out / 'target')))
    require('registry+' not in (crate / 'Cargo.lock').read_text(), f'{name}: registry source in the lock file')
    return out / 'target'


def cell_operands(nd, start):
    return sorted(off for off, va in content.operands(nd, start).items() if va == CELL)


def job(task):
    name, turn, scratch = task
    out, home = Path(scratch) / f'{name}-{turn}', Path(scratch) / f'{name}-{turn}-home'
    out.mkdir()
    home.mkdir()
    nd, windows = audit_node.Node(content.engine.Image()), PROGRAMS[name][2]
    codes, found = {s: nd.i.read(s, nd.i.starts[s]) for s in windows}, defaultdict(list)
    target = compile_program(name, out, home)
    for objs in content.programs(target):
        for start, rows in content.capture(objs, windows, codes, [str(out), str(ROOT)]).items():
            found[start] += rows
    shutil.rmtree(out)
    records = []
    for start in windows:
        require(found[start], f'{name}: no function with the code of {start:#x}')
        offsets = cell_operands(nd, start)
        # Every compiled function with this code must read the same cell at every such operand.
        contents = [fields.get(off) for _, fields, _, _ in found[start] for off in offsets]
        require(contents and all(c == contents[0] is not None for c in contents), f'{start:#x}: several contents')
        symbol, _, holes, body = min(found[start], key=lambda row: row[0])
        records.append({'start': hex(start), 'bytes': len(body), 'program': name, 'symbol': symbol, 'copies': len(found[start]),
                        'relocated': sorted(map(list, holes)), 'code': content.digest(body, holes), 'operands': offsets,
                        'content': contents[0]})
    return records


def rebuild():
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, \
            ProcessPoolExecutor(5, multiprocessing.get_context('spawn'), max_tasks_per_child=1) as pool:
        done = list(pool.map(job, [(name, turn, scratch) for turn in 'ab' for name in PROGRAMS]))
    first, second = done[:len(PROGRAMS)], done[len(PROGRAMS):]
    require(first == second, 'the two builds differ')
    rows = sorted((r for records in first for r in records), key=lambda r: int(r['start'], 16))
    cell = rows[0]['content']
    for r in rows:
        require(r.pop('content') == cell, f"{r['start']}: the programs compile different cells")
    return {'target_sha256': SHA256, 'cell': {'address': hex(CELL), 'content': cell}, 'windows': rows}


def check(records, target):
    """Judge everything stored against #115; returns the number of operands."""
    nd, total = target.node, 0
    require(records['target_sha256'] == SHA256, 'target')
    require([int(r['start'], 16) for r in records['windows']] == sorted(HOME), 'window list')
    require(records['cell']['address'] == hex(CELL), 'cell')
    kind, _, links = records['cell']['content']
    require(kind == 'obj' and [(at, d[0], d[2]) for at, d in links] == [(0, 'fn', nd.i.starts[INITIALIZER])], 'the cell names another function')
    verdict = nd.judge(records['cell']['content'], CELL, 0)
    require(verdict[0] == audit_node.EQUAL, f'the compiled cell is not that of #115: {verdict}')
    for r in records['windows']:
        start = int(r['start'], 16)
        require(r['program'] == HOME[start] and nd.i.starts.get(start) == r['bytes'], f'{start:#x}: program or FDE')
        code = nd.i.read(start, r['bytes'])
        require(sum(b - a for a, b in r['relocated']) < r['bytes'] and content.digest(code, r['relocated']) == r['code'], f'{start:#x}: code')
        for a, b in r['relocated']:
            if b - a == 4 and a and code[a - 1] in (0xe8, 0xe9):
                to = start + b + struct.unpack_from('<i', code, a)[0]
                require(to in nd.i.starts or nd.i.section(to) == '.plt', f'{start:#x}+{a}: branch to {to:#x}, no FDE start and not the PLT')
        require(r['operands'] == cell_operands(nd, start) and len(r['operands']) == PROGRAMS[r['program']][2][start], f'{start:#x}: operands')
        require(all([off, off + 4] in r['relocated'] for off in r['operands']), f'{start:#x}: an operand without a relocation')
        total += len(r['operands'])
    return total


def controls(records, target):
    """One changed bit or entry each. The last one is the older text of the initializer, as the unchanged harness compiles it."""
    def bit(text):
        return f'{int(text[0], 16) ^ 1:x}' + text[1:]

    def edit(change):
        changed = copy.deepcopy(records)
        change(changed)
        return changed, None
    row = records['windows'][0]
    start, holes = int(row['start'], 16), {x for a, b in row['relocated'] for x in range(a, b)}
    plain = next(x for x in range(row['bytes']) if x not in holes)
    branch = next(a for a, b in row['relocated'] if b - a == 4 and a and target.plain(start + a - 1, 1)[0] in (0xe8, 0xe9))
    older = next(f['content'] for w in json.loads((WI / (T + 'operand-content') / 'records.json').read_text())['windows']
                 if w['start'] == '0x2700cc0' for f in w['fields'] if f['offset'] == 448)
    state = records['cell']['content'][1]
    cases = {
        'cell state bit': edit(lambda r: r['cell']['content'].__setitem__(1, state[:48] + bit(state[48:]))),
        'cell address': edit(lambda r: r['cell'].update(address=hex(CELL ^ 8))),
        'initializer size': edit(lambda r: r['cell']['content'][2][0][1].__setitem__(2, 2363)),
        'code digest bit': edit(lambda r: r['windows'][0].update(code=bit(row['code']))),
        'relocated range dropped': edit(lambda r: r['windows'][0]['relocated'].pop()),
        'operand dropped': edit(lambda r: r['windows'][0]['operands'].pop()),
        'window dropped': edit(lambda r: r['windows'].pop(0)),
        'window start': edit(lambda r: r['windows'][0].update(start=hex(start ^ 1))),
        'program': edit(lambda r: r['windows'][0].update(program='other')),
        'node: code bit': (records, start + plain), 'node: branch bit': (records, start + branch),
        'node: operand bit': (records, start + row['operands'][0]), 'node: cell bit': (records, CELL + 24),
        'node: initializer bit': (records, INITIALIZER),
        'older initializer': edit(lambda r: r['cell'].update(content=older)),
    }
    for name, (changed, flip) in cases.items():
        target.flip = flip
        try:
            check(changed, target)
        except (ValueError, KeyError, IndexError, TypeError, struct.error) as reason:
            print(f'control rejected: {name} ({reason})')
            continue
        finally:
            target.flip = None
        raise ValueError(f'control accepted: {name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for option in ('--self-test', '--rebuild', '--write'):
        parser.add_argument(option, action='store_true')
    args = parser.parse_args()
    path, target = HERE / 'records.json', content.Target()
    if args.rebuild or args.write:
        built = json.loads(json.dumps(rebuild()))
        check(built, target)
        if args.write:
            path.write_text(json.dumps(built, separators=(',', ':')).replace('{"start"', '\n{"start"') + '\n')
        require(built == json.loads(path.read_text()), 'records.json is not what the programs compile')
        print(f'{len(PROGRAMS)} programs built twice, no registry source, empty CARGO_HOME: records.json reproduced')
    records = json.loads(path.read_text())
    total = check(records, target)
    print(f"{len(records['windows'])} functions, {sum(r['bytes'] for r in records['windows'])} bytes, code outside relocation fields equals #115")
    print(f'{total} operands name the cell {CELL:#x}; the cell compiled in the same program equals #115, with its initializer {INITIALIZER:#x}')
    if args.self_test:
        controls(records, target)
    return 0


if __name__ == '__main__':
    sys.exit(main())
