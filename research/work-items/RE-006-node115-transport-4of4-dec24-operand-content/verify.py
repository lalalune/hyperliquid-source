#!/usr/bin/env python3
"""Compiled content behind transport's open data operands of node #115: verify.py [--self-test] [--rebuild] [--write]

No option: judge every stored content against #115 again. --rebuild compiles each harness twice, each time with an empty
CARGO_HOME, and requires records.json. --write stores the records. Nothing captured or built is run.
The reading of objects and the comparison are those of RE-001-node115-operand-content-audit (lib.py, node.py).
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import copy
import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import shlex
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
AUDIT = WI / 'RE-001-node115-operand-content-audit'
sys.path.insert(0, str(AUDIT))
import lib  # noqa: E402
import node as audit_node  # noqa: E402
import engine  # noqa: E402

SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
T = 'RE-006-node115-transport-4of4-dec24-'
# harness: (where its build is, windows). A packet name means HARNESSES of its verify.py, a path a crate with a lock file.
SOURCES = {
    'shared-encode': (T + 'data-wave3', (0x26b00b0, 0x2700cc0, 0x2701050, 0x27013e0, 0x2701770, 0x5860f30, 0x58610b0, 0x5861230,
                                         0x58613b0, 0x5861530, 0x58616b0, 0x5861830, 0x58619b0, 0x5861b30, 0x5861cb0)),
    'greeting-debug': (T + 'data-wave2', (0x2b40880, 0x2b415d0, 0x2c7bc50, 0x2c7ca40, 0x2cd3e80, 0x2cd48d0, 0x57d1010, 0x57d12a0,
                                          0x581ea50, 0x5aa85a0, 0x5aa92e0)),
    'client-polls': (T + 'data-wave2', (0x5ab2680, 0x5ab2e60)),
    'address': (T + 'raw-equal-wave8', (0x24b8a80, 0x26a0fe0, 0x2afce10, 0x2cc9a70, 0x2e220e0, 0x5a2d200, 0x5a8b000)),
    'timed-decode': (T + 'raw-equal-wave5', (0x58606f0, 0x5860830, 0x5860970, 0x5860a90, 0x5860bb0, 0x5860cd0, 0x5860e10)),
    'ip-config-reader': (T + 'raw-equal-wave1', (0x15041b0, 0x1504280, 0x422eac0, 0x422ecc0, 0x4773910, 0x47739c0, 0x4773b10)),
    'alert-save': (T + 'unwind-wave5', (0x4773b90, 0x4783f20)),
    'async-greeting': (T + 'unwind-wave2', (0x2ced620, 0x5ab5b50)),
    'savep': (WI / (T + 'raw-equal-wave9') / 'harness/savep', (0x1505980, 0x17409d0, 0x4773ef0)),
    'request-inlined': (T + 'data-wave1', (0x2b79e30, 0x2b7a140)),
    'tcp-timed': (T + 'unwind-wave6', (0x2b698f0,)),
    'readers': (T + 'unwind-wave6', (0x480c6f0,)),
    'site-entry': (T + 'unwind-wave5', (0x4771f70,)),
    'digest-debug': (T + 'unwind-wave5', (0x5a2ead0,)),
    'receive-select': (T + 'unwind-wave4', (0x2ced6b0,)),
    'owned-lock': (T + 'unwind-wave4', (0x4e47900,)),
    'stream-connect': (T + 'unwind-wave3', (0x2b782e0,)),
    'alert-decoder': (T + 'unwind-wave3', (0x477ad40,)),
    'lock-profiles': (T + 'unwind-wave2', (0x4770c90,)),
    'chunk-write': (T + 'unwind-wave2', (0x5ab6ce0,)),
    'rate-buckets': (T + 'rate-buckets-call-once', (0x4784130,)),
    'local-semaphore': (T + 'data-wave7', (0x476fb90,)),
    'rate-reload': (T + 'data-wave3', (0x57d32a0,)),
    'b-write-sampling': (T + 'data-wave3', (0x4784750,)),
    'lock-drop': (T + 'data-wave1', (0x4771dc0,)),
    'connect': (T + 'data-wave1', (0x4784e20, 0x5ab3b90)),
    'report-writers': (T + 'read-fields-wave2', (0x2d4e520, 0x476f4a0, 0x476f710, 0x476f920, 0x4774800)),
    'json-readers': (T + 'read-fields-wave1', (0x526d450,)),
    'writer-drain': (WI / 'RE-012-i3911-writer-drain', (0x47718a0,)),
    'evm-decode': (None, (0x26ff830,)),
    'forward-loop': (WI / 'RE-006-i3911-transport-dec24-forward-loop/source', (0x5a35480,)),
    'file-readers': (None, (0x26a7660, 0x422fe40, 0x5a2fa70)),
    'error-ip': (None, (0x26a71c0, 0x5a2ff40)),
}
TWO_CRATES = WI / 'RE-001-node115-first-party-ws-thinlto-wave1-census/harness'
ERROR_IP = WI / 'RE-008-node115-error-ip/build.sh'
# Vendored copies of what those two builds would take from the registry.
VENDORED = {name: ROOT / 'src' / place for name, place in {
    **{n.rpartition('-')[0]: f'node-runtime/vendor/{n}' for n in (
        'autocfg-1.5.1', 'byteorder-1.5.0', 'itoa-1.0.19', 'memchr-2.8.3', 'num-traits-0.2.19', 'proc-macro2-1.0.107',
        'quote-1.0.47', 'rmp-serde-1.3.0', 'serde-1.0.229', 'serde_core-1.0.229', 'serde_derive-1.0.229',
        'serde_json-1.0.154', 'syn-3.0.10', 'unicode-ident-1.0.27', 'zmij-1.0.23')},
    'libc': 'net-utils/vendor/libc-0.2.191', 'rmp': 'node115-db/vendor/rmp-0.8.14',
    'paste': 'node115-l1-block-number-precompile/vendor/paste-1.0.15',
    'tikv-jemallocator': 'node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0'}.items()}
VENDORED['tikv-jemalloc-sys'] = WI / 'RE-012-node115-tcp-write-polls/sys'
# The LazyLock that 23 operands name. The harnesses above compile another text for its initializer; this packet matched it.
CELL, CELL_PACKET, CELL_NAME = 0x64f01c0, T + 'build-mode-initializer', '10build_mode9ARGUMENTS'
# Not settled: the static 0x64f06c0, for which the rate-buckets harness has a stand-in initializer (0x17785f0 in #115).
STAND_IN = {(0x4784130, 365)}
HOME = {start: name for name, (_, starts) in SOURCES.items() for start in starts}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(packet):
    path = WI / packet
    spec = importlib.util.spec_from_file_location('harness_packet', path / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path))
    spec.loader.exec_module(module)
    return module


def vendor(home, names):
    lines = [f'{n} = {{ path = "{VENDORED[n]}" }}\n' for n in sorted(names)]
    (home / 'config.toml').write_text('[patch.crates-io]\n' + ''.join(lines))


def no_registry(lock):
    require('registry+' not in lock.read_text(), f'{lock.name}: registry source')


def two_crates(closure, out, env, home):
    vendor(home, VENDORED)
    shutil.copytree(TWO_CRATES, out / 'crate', ignore=shutil.ignore_patterns('Cargo.lock'))
    closure.run(['cargo', '+1.95.0', 'build', f'-j{closure.JOBS}', '--offline', '--release', '--target', closure.TRIPLE,
                 '--manifest-path', out / 'crate/Cargo.toml'],
                dict(env, CARGO_TARGET_DIR=str(out / 'target'), RUSTFLAGS='-Csave-temps -Clinker=true'))
    no_registry(out / 'crate/Cargo.lock')


def evm_decode(closure, out, env, home):
    """The command of the packet's README. It names no --target: that changes the crate hashes and with them the units.
    The packet has 9 units for its own crate. Since bincode-fork grew, 10 or 11 give the code of #115 and 9 does not."""
    crate = WI / 'RE-012-node115-transport-evm-decode'
    no_registry(crate / 'Cargo.lock')
    closure.run(['cargo', '+1.95.0', 'build', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--manifest-path',
                 crate / 'Cargo.toml'], dict(env, CARGO_TARGET_DIR=str(out), RUSTFLAGS='-Csave-temps',
                                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS='10'))


def error_ip(closure, out, env, home):
    """The packet's own script: first mode only, dependencies from the checkout, no census of all modes."""
    vendor(home, ('autocfg', 'libc', 'num-traits', 'tikv-jemalloc-sys', 'tikv-jemallocator'))
    text = ERROR_IP.read_text()
    for old, new in (('tmp=$(mktemp -d "$PWD/work/compact-ip.XXXXXXXX")', f'tmp={shlex.quote(str(out))}'),
                     ('here=$(cd "$(dirname "$0")" && pwd)', f'here={shlex.quote(str(ERROR_IP.parent))}'),
                     ('for mode in first second key split swapped; do', 'for mode in first; do'),
                     (' --locked', ''), ('python3 -B "$here/census.py" "$tmp" "$@"\n', '')):
        require(text.count(old) == 1, f'one {old!r} in build.sh')
        text = text.replace(old, new)
    (out / 'build.sh').write_text(text)
    closure.run(['bash', out / 'build.sh'], env)
    no_registry(out / 'probe/Cargo.lock')
    shutil.rmtree(out / 'target')


def compile_harness(name, out, home):
    closure = load('RE-006-node115-transport-unwind-closure-dec24').closure
    source, env = SOURCES[name][0], closure.environment(home)
    if isinstance(source, Path):
        closure.cargo(source, out, dict(env, RUSTFLAGS='-Csave-temps -Clinker=true'))
    elif source is None:
        {'file-readers': two_crates, 'error-ip': error_ip, 'evm-decode': evm_decode}[name](closure, out, env, home)
    elif name == 'rate-buckets':
        load(source).buckets(out, env)
    else:
        module = load(source)
        build = getattr(module, 'HARNESSES', {}).get(name)
        if build is None:
            module.compile_harness(name, out, env)
        else:
            (build[0] if isinstance(build, tuple) else build)(out, env)


def programs(folder):
    """Relocatable objects by the program or library they belong to, each content once."""
    out = defaultdict(dict)
    for path in sorted(p for p in sorted(folder.rglob('*.o')) if 'no-opt' not in p.name and p.is_file()):
        data = path.read_bytes()
        if data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', data, 16) == (1, 62):
            out[str(path.parent.relative_to(folder)), path.name.split('.')[0]].setdefault(data, path.name)
    return [[lib.objects.Object(n, d) for d, n in blobs.items()] for _, blobs in sorted(out.items())]


def shorten(d, roots):
    """The content without the folder it was built in: a path in the checkout or in the scratch folder starts with ~/."""
    if isinstance(d, list) and d and d[0] == 'got':
        return [d[0], lib.short(d[1]), shorten(d[2], roots)]
    if not isinstance(d, list) or not d:
        return d
    if d[0] == 'fn':
        return [d[0], lib.short(d[1]), *d[2:]]
    where = lib.location(d)
    if where:
        for root in roots:
            if where[0].startswith(root + '/'):
                path = ('~/' + where[0][len(root) + 1:]).encode()
                return ['obj', (bytes(8) + struct.pack('<QII', len(path), *where[1:])).hex(), [[0, ['bytes', path.hex()]]]]
        return ['obj', d[1], [[0, ['bytes', where[0].encode().hex()]]]]
    return ['obj', d[1], [[o, shorten(x, roots)] for o, x in d[2]]] if d[0] == 'obj' else d


def operands(nd, start):
    """{field offset: address} of the operands that reach data, directly or through a GOT slot."""
    code, out = nd.i.read(start, nd.i.starts[start]), {}
    for off, (form, end, _) in engine.decode(code, start)[0].items():
        if form == 'rip':
            va = start + end + struct.unpack_from('<i', code, off)[0]
            slot = nd.i.got.get(va)
            if nd.i.section(slot if isinstance(slot, int) else va) in ('.rodata', '.data.rel.ro', '.data', '.bss'):
                out[off] = va
    return out


def capture(objs, wanted, codes, roots):
    """{window: [(symbol, {offset: content})]} of the compiled functions that are equal outside their relocation fields."""
    from capture import tails
    program, out = lib.Compiled(objs), defaultdict(list)
    for o in objs:
        for _, f in o.funcs:
            starts = [s for s in wanted if len(codes[s]) == f[5]]
            if not starts:
                continue
            body = o.body(f[3])[f[4]:f[4] + f[5]]
            holes = [lib.spans(k, at - f[4]) for at, k, _, _ in o.rela(f[3]) if f[4] <= at < f[4] + f[5]]
            same = [s for s in starts if lib.mask(codes[s], holes) == lib.mask(body, holes)]
            if same:
                fields = {at: shorten(d, roots) for at, _, d in program.fields(o, f, tails(body))}
                for s in same:
                    out[s].append((lib.short(f[0]), fields, holes, body))
    return out


def digest(body, holes):
    """SHA-256 of a function with zeros in its relocation fields."""
    return hashlib.sha256(lib.mask(body, holes)).hexdigest()


def compiled_cell(scratch, turn):
    closure = load('RE-006-node115-transport-unwind-closure-dec24').closure
    out, home = Path(scratch) / f'cell-{turn}', Path(scratch) / f'cell-{turn}-home'
    out.mkdir()
    home.mkdir()
    load(CELL_PACKET).build(out, closure.environment(home))
    found = []
    for objs in programs(out):
        program = lib.Compiled(objs)
        for o in objs:
            for i, s in enumerate(o.syms):
                if CELL_NAME in s[0] and s[1] == 1 and 0 < s[3] < len(o.secs):
                    content = shorten(program.referent(o, i, 0), [str(out), str(ROOT)])
                    if content not in found:
                        found.append(content)
    shutil.rmtree(out)
    require(len(found) == 1, f'{len(found)} contents of the cell')
    return found[0]


def job(args):
    name, turn, scratch = args
    if name == 'cell':
        return compiled_cell(scratch, turn)
    out, home = Path(scratch) / f'{name}-{turn}', Path(scratch) / f'{name}-{turn}-home'
    out.mkdir()
    home.mkdir()
    nd = audit_node.Node(engine.Image())
    wanted = SOURCES[name][1]
    codes, found = {s: nd.i.read(s, nd.i.starts[s]) for s in wanted}, defaultdict(list)
    try:
        compile_harness(name, out, home)
        for objs in programs(out):
            for start, rows in capture(objs, wanted, codes, [str(out), str(ROOT)]).items():
                found[start] += rows
    finally:
        shutil.rmtree(out)
    records = []
    for start in wanted:
        require(found[start], f'{start:#x}: {name} compiles no function with its code')
        ops = operands(nd, start)

        def rank(row):
            kinds = [nd.judge(row[1][o], va, start)[0] if o in row[1] else audit_node.OPEN for o, va in ops.items()]
            return sum(audit_node.RANK[k] ** 2 for k in kinds), row[0], json.dumps(row[1], sort_keys=True)
        rows = sorted(found[start], key=rank)
        _, content_of, holes, body = rows[0]
        fields = []
        for off, va in sorted(ops.items()):
            content = content_of.get(off)
            verdict = nd.judge(content, va, start) if content else (audit_node.OPEN, 'no relocation in the build')
            fields.append({'offset': off, 'content': content, 'class': verdict[0], 'note': verdict[1]})
        records.append({'start': hex(start), 'bytes': len(codes[start]), 'harness': name, 'symbol': rows[0][0],
                        'relocated': sorted(map(list, holes)), 'code': digest(body, holes),
                        'functions_with_this_code': len({json.dumps(r[1], sort_keys=True) for r in rows}), 'fields': fields})
    return records


def rebuild():
    names = [*SOURCES, 'cell']
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, \
            ProcessPoolExecutor(int(os.environ.get('CLOSURE_PARALLEL', '4')), multiprocessing.get_context('spawn'),
                                max_tasks_per_child=1) as pool:
        done = list(pool.map(job, [(n, t, scratch) for t in 'ab' for n in names]))
    half = len(names)
    for name, a, b in zip(names, done[:half], done[half:]):
        require(a == b, f'{name}: the two builds differ')
    windows = sorted((r for rows in done[:half - 1] for r in rows), key=lambda r: int(r['start'], 16))
    return {'target_sha256': SHA256, 'cell': {'address': hex(CELL), 'packet': CELL_PACKET, 'content': done[half - 1]},
            'windows': windows}


class Target:
    """Node #115. A control passes the address of one byte that it wants flipped."""

    def __init__(self):
        self.node = audit_node.Node(engine.Image())
        self.plain, self.flip = self.node.i.read, None
        self.node.i.read = self.read

    def read(self, va, size):
        raw = self.plain(va, size)
        if raw and self.flip is not None and va <= self.flip < va + size:
            raw = bytearray(raw)
            raw[self.flip - va] ^= 1
            raw = bytes(raw)
        return raw


def check(records, target):
    """Judge the stored content against #115 again; nothing is taken from the stored classes."""
    nd, count = target.node, Counter()
    require(records['target_sha256'] == SHA256, 'target')
    require([int(r['start'], 16) for r in records['windows']] == sorted(HOME), 'window list')
    cell = records['cell']
    require((cell['address'], cell['packet']) == (hex(CELL), CELL_PACKET), 'cell')
    require(nd.judge(cell['content'], CELL, 0)[0] == audit_node.EQUAL, 'the compiled cell differs from #115')
    for r in records['windows']:
        start = int(r['start'], 16)
        require(r['harness'] == HOME[start] and nd.i.starts.get(start) == r['bytes'], f'{start:#x}: harness or FDE')
        code = nd.i.read(start, r['bytes'])
        require(sum(b - a for a, b in r['relocated']) < r['bytes'] and digest(code, r['relocated']) == r['code'], f'{start:#x}: code')
        for a, b in r['relocated']:
            if b - a == 4 and a and code[a - 1] in (0xe8, 0xe9):
                to = start + b + struct.unpack_from('<i', code, a)[0]
                require(to in nd.i.starts or nd.i.section(to) == '.plt', f'{start:#x}+{a}: branch to {to:#x}, neither the start of an FDE nor the PLT')
        ops = operands(nd, start)
        require([f['offset'] for f in r['fields']] == sorted(ops), f'{start:#x}: operands')
        for f in r['fields']:
            va = ops[f['offset']]
            verdict = nd.judge(f['content'], va, start) if f['content'] else (audit_node.OPEN, 'no relocation in the build')
            require(verdict == (f['class'], f['note']), f"{start:#x}+{f['offset']}: {verdict} is not the stored class")
            if verdict[0] == audit_node.DIFFERS and va == CELL:
                count['equal by the build-mode packet'] += 1
            elif verdict[0] == audit_node.DIFFERS and (start, f['offset']) in STAND_IN:
                count['open: a stand-in initializer'] += 1
            else:
                require(verdict[0] in (audit_node.EQUAL, audit_node.PATHLINE), f"{start:#x}+{f['offset']}: {verdict}")
                count[verdict[0]] += 1
    return count


def controls(records, target):
    """One changed bit or entry each; every one must be rejected."""
    def edit(change):
        changed = copy.deepcopy(records)
        change(changed)
        return changed, None

    def bit(text):
        return f'{int(text[0], 16) ^ 1:x}' + text[1:]
    windows = records['windows']
    at, field = next((i, j) for i, w in enumerate(windows) for j, f in enumerate(w['fields'])
                     if f['class'] == audit_node.EQUAL and f['content'][0] == 'bytes')
    link = next((i, j) for i, w in enumerate(windows) for j, f in enumerate(w['fields'])
                if f['class'] == audit_node.PATHLINE)
    start = int(windows[at]['start'], 16)
    data = operands(target.node, start)[windows[at]['fields'][field]['offset']]
    holes = {x for a, b in windows[at]['relocated'] for x in range(a, b)}
    plain = next(x for x in range(windows[at]['bytes']) if x not in holes)
    branch = next(start + a for w in windows for start in [int(w['start'], 16)] for a, b in w['relocated']
                  if b - a == 4 and a and target.plain(start + a - 1, 1)[0] in (0xe8, 0xe9))
    state = records['cell']['content'][1]
    cases = {
        'content bit': edit(lambda r: r['windows'][at]['fields'][field]['content'].__setitem__(
            1, bit(r['windows'][at]['fields'][field]['content'][1]))),
        'class of a Location': edit(lambda r: r['windows'][link[0]]['fields'][link[1]].update({'class': audit_node.EQUAL, 'note': ''})),
        'operand dropped': edit(lambda r: r['windows'][at]['fields'].pop(field)),
        'operand offset': edit(lambda r: r['windows'][at]['fields'][field].update(offset=windows[at]['fields'][field]['offset'] ^ 1)),
        'content missing': edit(lambda r: r['windows'][at]['fields'][field].update(content=None)),
        'code digest bit': edit(lambda r: r['windows'][at].update(code=bit(r['windows'][at]['code']))),
        'relocated range': edit(lambda r: r['windows'][at]['relocated'].pop()),
        'window dropped': edit(lambda r: r['windows'].pop(at)),
        'window start': edit(lambda r: r['windows'][at].update(start=hex(start ^ 1))),
        'window size': edit(lambda r: r['windows'][at].update(bytes=windows[at]['bytes'] ^ 1)),
        'harness': edit(lambda r: r['windows'][at].update(harness='other')),
        'cell state bit': edit(lambda r: r['cell']['content'].__setitem__(1, state[:48] + bit(state[48:]))),
        'cell address': edit(lambda r: r['cell'].update(address=hex(CELL ^ 1))),
        'target digest bit': edit(lambda r: r.update(target_sha256=bit(SHA256))),
        'node: data bit': (records, data), 'node: code bit': (records, start + plain),
        'node: branch bit': (records, branch), 'node: cell bit': (records, CELL + 24)}
    for name, (changed, flip) in cases.items():
        target.flip = flip
        try:
            check(changed, target)
        except (ValueError, KeyError, IndexError, TypeError, struct.error):
            continue
        finally:
            target.flip = None
        raise ValueError(f'control accepted: {name}')
    return len(cases)


def dump(records):
    rows = ',\n'.join('  ' + json.dumps(w, separators=(',', ':')) for w in records['windows'])
    return (f'{{\n "target_sha256": "{SHA256}",\n "cell": {json.dumps(records["cell"], separators=(",", ":"))},\n'
            f' "windows": [\n{rows}\n ]\n}}\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for option in ('--self-test', '--rebuild', '--write'):
        parser.add_argument(option, action='store_true')
    args = parser.parse_args()
    path, target = HERE / 'records.json', Target()
    if args.rebuild or args.write:
        built = json.loads(json.dumps(rebuild()))
        check(built, target)
        if args.write:
            path.write_text(dump(built))
        require(built == json.loads(path.read_text()), 'records.json is not what the harnesses compile')
        print(f'rebuilt twice, each with an empty CARGO_HOME and no registry source: {len(SOURCES) + 1} harnesses, records.json reproduced')
    records = json.loads(path.read_text())
    count = check(records, target)
    print(f"{len(records['windows'])} windows, {sum(count.values())} data operands: " +
          ', '.join(f'{n} {k}' for k, n in sorted(count.items())))
    if args.self_test:
        print(f'{controls(records, target)} controls rejected')


if __name__ == '__main__':
    main()
