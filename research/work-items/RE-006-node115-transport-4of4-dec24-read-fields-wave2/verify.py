#!/usr/bin/env python3
"""Blind values for more transport fields of node #115 that were only read before: verify.py [--self-test] [--rebuild] [--write]

Rules, acceptance, records and command line are those of read-fields wave 1; only the sources are new. No option: compare each
stored value with #115 again and make each `local` choice again. --rebuild compiles every source twice, each time with an
empty CARGO_HOME, and requires records.json. Nothing captured or built is run.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
WAVE1 = WI / 'RE-006-node115-transport-4of4-dec24-read-fields-wave1'
BLOCKING = WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave2'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load('read_fields_wave1', WAVE1)
local, closure, require = base.local, base.closure, base.require
base.HERE = HERE
base.SOURCES = {
    'report-writers': (None, (0x2d4e520, 0x476f4a0, 0x476f710, 0x476f920, 0x4774800)),
    'rate-charge': (HERE / 'harness/rate-charge', (0x59db3a0,)),
    'blocking': (None, (0x4e465a0, 0x4e49490))}
base.HOME = {start: name for name, (_, starts) in base.SOURCES.items() for start in starts}

# The writers are built from src/net-utils of the revision that their packets were written for. Later ones give other code.
REVISION, TRIPLE = '64667fec4e', closure.TRIPLE
JSON, LINES = 'RE-012-node115-report-json', 'RE-012-node115-report-lines'
FRAMING = 'RE-012-node115-json-framing'
PATCHES = WI / 'RE-006-node115-transport-4of4-dec24-data-wave1/harness/tcp-reports/Cargo.toml'
VENDOR = {  # versions that the lock file of that revision names, from this repository
    'serde_json': 'node-runtime/vendor/serde_json-1.0.154', 'tokio': 'net-utils/vendor/tokio-1.53.1',
    'itoa': 'node115-risk-question-entry/vendor/itoa-1.0.11', 'tokio-macros': 'net-utils/vendor/tokio-macros-2.7.2',
    'num-traits': 'node-runtime/vendor/num-traits-0.2.19', 'autocfg': 'node-runtime/vendor/autocfg-1.5.1',
    'zmij': 'node-runtime/vendor/zmij-1.0.23'}
TOKIO = '["fs", "io-util", "io-std", "macros", "net", "parking_lot", "rt", "rt-multi-thread", "sync", "time"]'


def replace(path, *pairs):
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        require(old in text, f'{path}: {old!r} not found')
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


def manifest(tree):
    """The report program of the revision, with every registry package replaced by a copy in the repository."""
    crate = tree / 'research/work-items' / JSON
    paths = {k: (PATCHES.parent / v).resolve().relative_to(ROOT) for k, v in
             re.findall(r'(?m)^([\w-]+) = \{ path = "([^"]+)" \}', PATCHES.read_text(encoding="utf-8").split('[patch.crates-io]')[1])}
    paths.update({k: Path('src') / v for k, v in VENDOR.items()})
    lines = [f'{k} = {{ path = "{tree / p if (tree / p).exists() else ROOT / p}" }}' for k, p in sorted(paths.items())]
    lines.append(f'syn3 = {{ package = "syn", path = "{ROOT}/src/node-runtime/vendor/syn-3.0.10" }}')
    text = (crate / 'Cargo.toml').read_text(encoding="utf-8").replace('["full"]', TOKIO)
    head, tail = text.split('[patch.crates-io]')
    (crate / 'Cargo.toml').write_text(head + '[patch.crates-io]\n' + '\n'.join(lines) + '\n\n[profile' + tail.split('[profile', 1)[1], encoding="utf-8")
    (crate / 'Cargo.lock').unlink()
    return crate


def writers(out, env):
    """The steps of the json-framing entry of RE-002-i11364-unwind-sweep-transport-builders, without a registry."""
    tree, items = out / 'tree', out / 'tree/research/work-items'
    tree.mkdir()
    archive = subprocess.run(['git', 'archive', REVISION, 'src', *(f'research/work-items/{n}' for n in (
        JSON, LINES, FRAMING, 'RE-012-node115-tcp-reports'))], cwd=ROOT, capture_output=True, check=True,
        env=dict(os.environ, GIT_LFS_SKIP_SMUDGE='1'))
    subprocess.run(['tar', '-x', '-C', tree], input=archive.stdout, check=True)
    replace(items / LINES / 'stream.rs', ('{build_mode', '{latency_ema_projection, time_producer, build_mode'))
    for name in (LINES, FRAMING):  # the only anyhow is the one in the repository
        replace(items / name / 'build.py', ("'/vendor/anyhow-' not in", "'/vendor/anyhow-' in"))
    (out / 'bin').mkdir()
    shutil.copy(HERE / 'cc', out / 'bin/cc')
    env = dict(env, RUSTFLAGS='-Csave-temps', CARGO_TARGET_DIR=str(out / 'locked'), PATH=f"{out / 'bin'}:{env['PATH']}",
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(out / 'bin/cc'))
    crate = manifest(tree)
    (out / 'a.json').write_text(closure.run(
        ['cargo', '+1.95.0', 'build', f'-j{closure.JOBS}', '--offline', '--release', '--features', 'raw-value',
         '--manifest-path', crate / 'Cargo.toml', '--message-format=json'], env, tree), encoding="utf-8")
    require('registry+' not in (crate / 'Cargo.lock').read_text(encoding="utf-8"), 'registry source in Cargo.lock')

    def step(packet, *words):
        closure.run([sys.executable, '-B', packet / 'build.py', *words], env, tree)

    step(items / LINES, out / 'locked', out / 'a.json', out / 'writers')
    step(items / FRAMING, out / 'a.json', out / 'exact')
    # The vectors are built from a second copy: Liner's drop is not inlined, the flush unit keeps the drop of io::Error.
    liner, record = (tree / 'src/node115-base/src' / n for n in ('liner.rs', 'record_writer.rs'))
    text, n = re.subn(r' *#\[inline\]\n( *fn drop\()', r'\1', liner.read_text(encoding="utf-8"), count=1)
    require(n == 1, 'drop of Liner')
    liner.write_text(text, encoding="utf-8")
    record.write_text(record.read_text(encoding="utf-8") + '#[inline(never)] pub fn retain_drop() { std::hint::black_box('
                      'std::ptr::drop_in_place::<std::io::Error> as *const ()); }\n', encoding="utf-8")
    step(items / LINES, out / 'locked', out / 'a.json', out / 'vectors')
    return [out / 'exact', out / 'writers', out / 'vectors']


def blocking(folders, node, wanted):
    """Rows of the two windows by the rules of raw-equal wave 2; a guess among copies goes through `local`."""
    wave2 = load('raw_equal_wave2', BLOCKING)
    placer, uc, target, families, out = wave2.placer, base.uc, node.target, {}, {}
    for folder in folders:
        paths = sorted(p for p in Path(folder).glob('driver*.o') if 'no-opt' not in p.name)
        build = placer.Build([p.read_bytes() for p in paths], placer.library())
        engine = wave2.sole.Placer(node, build)
        for obj in build.objects:
            for _, sec, offset, size in obj.functions():
                for start in wanted:
                    if target.fdes[start]['end'] - start != size:
                        continue
                    body, fields = obj.body(sec, offset, size)
                    if not uc.same_code(body, fields, target.body(start, size)):
                        continue
                    rows = []
                    for at, kind, symbol, rule, value, copies in engine.place(obj, sec, offset, size, start):
                        chosen = []
                        if rule in ('near', 'near-ref'):
                            chosen = sorted(v + 4 for v in copies)
                            family = families.get(tuple(chosen)) or local.Family(node, chosen)
                            families[tuple(chosen)] = family
                            copy = family.agree(start)
                            rule, value = ('local', copy - 4) if copy is not None else ('', None)
                        if rule not in local.KEPT or value is None:
                            rule, value, chosen = '', None, []
                        rows.append([at, kind, local.units.raw_equal.plain(symbol), rule, value, chosen])
                    require(start not in out or out[start] == rows, f'{start:#x}: compiled functions place differently')
                    out[start] = rows
    require(sorted(out) == sorted(wanted), 'a blocking window has no compiled function')
    return out, [sum(f.score()[i] for f in families.values()) for i in (0, 1)]


def job(args):
    name, turn, scratch = args
    if name != 'blocking':
        rows, scores = wave1_job(args)
        # The name of an unnamed constant has a hash of its unit, which depends on the build folder.
        return {start: [[at, kind, re.sub(r'anon\.[0-9a-f]{32}', 'anon', symbol), *rest] for at, kind, symbol, *rest in fields]
                for start, fields in rows.items()}, scores
    out, home = Path(scratch) / f'{name}-{turn}', Path(scratch) / f'{name}-{turn}-home'
    out.mkdir()
    home.mkdir()
    build = load('unwind_wave2', WI / 'RE-006-node115-transport-4of4-dec24-unwind-wave2').HARNESSES[name]
    return blocking(build(out, closure.environment(home)), base.blinded(), base.SOURCES[name][1])


def compile_harness(name, out, env):
    return writers(out, env) if name == 'report-writers' else wave1_compile(name, out, env)


def without_support():
    done = json.loads((WAVE1 / 'records.json').read_text(encoding="utf-8"))['windows']
    return wave1_without() - {(int(r['start'], 16), f['offset']) for r in done for f in r['fields'] if f['equal']}


def controls(node, wanted, data):
    """The controls of wave 1, for the rules that occur here."""
    def pick(rows, test):
        return next(f for r in rows['windows'] for f in r['fields'] if test(f))

    def content(f):
        return f['rule'] == 'content' and f['equal']

    def chosen(f):
        return f['rule'] == 'local' and f['equal']

    def another(rows):
        f = pick(rows, chosen)
        f.update(value=next(c for c in f['copies'] if c != f['value'] + 4) - 4, equal=False)

    def left_out(rows):
        f = pick(rows, chosen)
        f['copies'] = [c for c in f['copies'] if c != f['value'] + 4]

    cases = {
        'value bit': lambda r: pick(r, content).update(value=pick(r, content)['value'] ^ 1),
        'sole callee bit': lambda r: pick(r, lambda f: f['rule'] == 'sole' and f['equal']).update(value=0),
        'wrong value called equal': lambda r: pick(r, lambda f: f['equal'] is False).update(equal=True),
        'equal value called wrong': lambda r: pick(r, content).update(equal=False),
        'another copy, called wrong': another, 'chosen copy left out': left_out,
        'rule name': lambda r: pick(r, content).update(rule='near'),
        'field left out': lambda r: r['windows'][0]['fields'].pop(),
        'field offset': lambda r: r['windows'][0]['fields'][0].update(offset=1),
        'open field with a value': lambda r: pick(r, lambda f: f['rule'] == '').update(value=0),
        'window size': lambda r: r['windows'][0].update(bytes=r['windows'][0]['bytes'] - 1),
        'target digest': lambda r: r.update(target_sha256='0' + base.uc.SHA256[1:])}
    for name, damage in cases.items():
        rows = base.copy.deepcopy(data)
        damage(rows)
        require(rows != data, f'control without effect: {name}')
        base.reject(name, node, wanted, rows)
    unblinded = base.copy.copy(node)
    unblinded.data = node.target.data
    base.reject('unblinded image', unblinded, wanted, data)


wave1_job, wave1_compile, wave1_without = base.job, base.compile_harness, base.without_support
base.job, base.compile_harness, base.without_support, base.controls = job, compile_harness, without_support, controls

if __name__ == '__main__':
    sys.exit(base.main())
