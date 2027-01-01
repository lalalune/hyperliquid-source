"""The harness builds that bindings.py reads: name -> build(out, env), which returns the folders that hold the objects.

Most are the harnesses of earlier packets, called through their own scripts. Every build is offline with rustc 1.95.0.
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

closure, WI, ROOT = data.closure, data.closure.WI, data.closure.ROOT


def load(packet, name='verify'):
    sys.path.insert(0, str(WI / packet))
    try:
        spec = importlib.util.spec_from_file_location(f'{packet}_{name}'.replace('-', '_'), WI / packet / f'{name}.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.pop(0)


def elves(make):
    """Only the relocatable objects of a build: some folders also hold bitcode under the same suffix."""
    def build(out, env):
        folder, seen = out / 'elves', set()
        folders = make(out, env)
        folder.mkdir()
        for path in sorted({p for f in folders for p in sorted(Path(f).rglob('*.o'))}):
            blob = path.read_bytes()
            if blob[:4] == b'\x7fELF' and blob[16:18] == b'\x01\0' and 'no-opt' not in path.name and blob not in seen:
                seen.add(blob)
                (folder / f'{len(seen)}-{path.name}').write_bytes(blob)
        return [folder]
    return build


def earlier(packet, name):
    return elves(lambda out, env: load(packet).HARNESSES[name][0](out, env)
                 if isinstance(load(packet).HARNESSES[name], tuple) else load(packet).HARNESSES[name](out, env))


def crate(folder, flags='-Csave-temps -Awarnings', *words):
    """A registry-free harness, built from a copy whose relative paths are made absolute."""
    def build(out, env):
        source, copy = (WI / folder).resolve(), out / 'source'
        shutil.copytree(source, copy)
        for path in sorted(copy.rglob('Cargo.toml')):
            home = source / path.relative_to(copy).parent

            def absolute(m):
                to = (home / m[1]).resolve()
                return m[0] if copy_of(to, source) else f'path = "{to}"'
            path.write_text(re.sub(r'path = "([^"]+)"', absolute, path.read_text()))
        for path in sorted(copy.rglob('*.rs')):
            home = source / path.relative_to(copy).parent
            path.write_text(re.sub(r'path = "([^"]+)"', absolute, path.read_text()))
        return [closure.cargo(copy, out / 'target', dict(env, RUSTFLAGS=flags), *words)]

    def copy_of(to, source):
        return to == source or source in to.parents
    return elves(build)


def rw_action(out, env):
    """The four rustc commands of the packet that matched 0x4772530."""
    module = load('RE-006-i3911-transport-dec24-rw-action-factory')
    source = out / 'source'
    shutil.copytree(WI / 'RE-006-i3911-transport-dec24-rw-action-factory/source', source)
    (source / 'out').mkdir()
    for command in module.BUILD:
        closure.run(command, env, source)
    return [source / 'out']


def alert(out, env):
    """The alert readers of unwind wave 2, with the vendored crates under the folder that the panic locations name."""
    folder = WI / 'RE-002-node115-config-median-user-state-readers/harness'
    flags = '-Csymbol-mangling-version=v0 ' + load(SECOND).remap(folder)
    return [closure.cargo(folder, out, dict(env, RUSTFLAGS=flags), '-p', 'config_probe', '--features', 'alert')]


def packet_cargo(folder, *words, verb='build', flags='-Csave-temps'):
    """A packet's own cargo command with the local registry cache, for harnesses whose lock names registry crates."""
    def build(out, env):
        closure.run(['cargo', '+1.95.0', verb, '-j4', '--release', '--offline', '--locked', '--manifest-path',
                     WI / folder / 'Cargo.toml', *words],
                    dict(os.environ, CARGO_TARGET_DIR=str(out / 't'), RUSTFLAGS=flags, CARGO_INCREMENTAL='0',
                         CARGO_NET_OFFLINE='true'))
        return [out / 't']
    return elves(build)


def recipe(name, script=None, revision=None):
    """A recipe of the unwind sweep of the builders; its scratch copy of an older revision goes under this folder."""
    def build(out, env):
        module = load(BUILDERS)
        module.WORK, objects = out / 'scratch', out / 'objects'
        objects.mkdir()
        if revision:
            module.SOURCE = {name: module.OLD}
        module.run_recipe(name, script(module) if script else module.RECIPES[name], objects)
        return [objects]
    return elves(build)


def slot(module):
    """0x476fb90: the packet's own copy of the module it compared, with three codegen units."""
    return ('cp $p/ip-before-worker.txt src/net-utils/src/ip_semaphore.rs; '
            'cp $i/RE-012-node115-pool-constructor/profile-before.txt src/net-utils/src/ip_semaphore/profile.rs; '
            'export RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils"; '
            f'CARGO_TARGET_DIR=$o/3 {module.DEP} --manifest-path $p/Cargo.toml --bin ip-admission '
            '--config profile.release.package.ip-admission.codegen-units=3')


def greeting(out, env):
    """The decoder of the greeting packet, by its own replay."""
    packet = WI / 'RE-012-node115-transport-greeting-decode'
    closure.run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--no-run', '--quiet', '--manifest-path',
                 packet / 'Cargo.toml'], dict(os.environ, CARGO_TARGET_DIR=str(out / 't'), CARGO_NET_OFFLINE='true'))
    load('RE-012-node115-transport-greeting-decode/placed-decoder', 'replay').build(out / 't', True, True)
    (out / 'object').mkdir()
    shutil.copy(out / 't/decoder.o', out / 'object')
    return [out / 'object']


WAVE2 = 'RE-006-node115-transport-4of4-dec24-unwind-wave2'
FIRST, SECOND, FOURTH = (f'RE-006-node115-transport-4of4-dec24-data-wave{n}' for n in (1, 2, 4))
BUILDERS = 'RE-002-i11364-unwind-sweep-transport-builders'
WAVE4, WAVE5 = 'RE-006-node115-transport-4of4-dec24-unwind-wave4', 'RE-006-node115-transport-4of4-dec24-unwind-wave5'

LOADER = """#[inline]
#[track_caller]
fn load_alert_config() -> Source {
    open_tracker(Spec {
        path: alert_config_path(),
        create: true,
    })
}

"""


def last(out, env):
    """The closures of savep() in the two builds of the writer's packet, and the constructor 0x4784130 with one change:
    the loader runs as a function that bool::then calls."""
    first, second, third = out / 'a-savep', out / 'alert-save', out / 'new'
    for folder in (first, second, third):
        folder.mkdir()
    closure.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--offline', '--locked', '--manifest-path',
                 WI / 'RE-012-i3911-a-savep/Cargo.toml', '--target-dir', first / 'locked'],
                dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps'))
    load('RE-012-i3911-a-savep', 'rebuild').build(first, 2)
    saved = load(WAVE5).alert_save(second, env)
    copy = out / 'new-source'
    shutil.copytree(WI / 'RE-012-i3911-rate-buckets-new-4784130/harness', copy, ignore=shutil.ignore_patterns('target'))
    for path in sorted(copy.rglob('Cargo.toml')):
        path.write_text(re.sub(r'(\.\./)+src/', f'{ROOT}/src/', path.read_text()))
    main = copy / 'src/main.rs'
    text = main.read_text()
    old = """            source: Some(open_tracker(Spec {
                path: alert_config_path(),
                create: true,
            })),
"""
    closure.require(text.count(old) == 1 and text.count('impl RateBuckets {') == 1, 'the constructor harness has changed')
    main.write_text(text.replace(old, '            source: true.then(load_alert_config),\n')
                    .replace('impl RateBuckets {', LOADER + 'impl RateBuckets {'))
    return [first / 'valid', *saved, *crate(str(copy))(third, env)]


HARNESSES = {
    'lz4-poll': earlier(WAVE4, 'lz4-poll'),
    'sampler': earlier(WAVE5, 'sampler'),
    'getters': earlier(WAVE5, 'getters'),
    'rw-action': elves(rw_action),
    'forward-loop': crate('RE-006-i3911-transport-dec24-forward-loop/source', '-Csave-temps -Clinker=true'),
    'buckets-new': crate('RE-012-i3911-rate-buckets-new-4784130/harness'),
    'tracker-load': crate('RE-012-i3911-rate-buckets-tracker-load-477dea0/harness'),
    'lz4-timing': earlier(WAVE2, 'lz4-timing'),
    'alert': elves(alert),
    'tcp-reports': earlier(FIRST, 'tcp-reports'),
    'alert-decoder': earlier(SECOND, 'alert-decoder'),
    'lz4-decoder': earlier(SECOND, 'lz4-decoder'),
    'frame-poll': earlier(FOURTH, 'frame-poll'),
    'abci-decode': crate('RE-012-node115-transport-abci-decode'),
    'greeting': elves(greeting),
    'rate-charge': packet_cargo('RE-012-node115-rate-charge'),
    'serialize-wave2': packet_cargo('RE-001-node115-first-party-serialize-wave2-census/harness'),
    'serialize-wave3': packet_cargo('RE-001-node115-first-party-serialize-wave3-census/harness'),
    'evm-decode': recipe('RE-012-node115-transport-evm-decode'),
    'registry-key': recipe('RE-012-node115-json-framing'),
    'semaphore-slot': recipe('RE-012-node115-timed-acquire', slot, True),
    'RE-012-node115-rw-observers': recipe('RE-012-node115-rw-observers'),
    'RE-012-node115-registry-keys': recipe('RE-012-node115-registry-keys'),
    'metered-sends': crate('RE-006-i3911-transport-dec24-metered-sends/source'),
    'writer-drain': packet_cargo('RE-012-i3911-writer-drain'),
    'rpc-reply': packet_cargo('RE-012-node115-runtime-high-rpc-reply/model'),
    'last-functions': elves(last),
}
