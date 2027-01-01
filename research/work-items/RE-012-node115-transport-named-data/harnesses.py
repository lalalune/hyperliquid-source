"""Builds of the transport functions whose data this packet compares: name -> (make(out, env), #115 windows).

Every build uses the sources of the packet that matched the functions. make() returns the folders with the objects.
Nothing is linked: the linker of closure.py keeps the objects of the target program. Builds marked `cached` have a lock
file that names crates.io; they run offline from the local cargo cache, all others with an empty CARGO_HOME.
"""
import contextlib
import importlib.util
from pathlib import Path
import re
import shutil
import sys

import named

ROOT, WI, HERE = named.ROOT, named.WI, Path(__file__).resolve().parent
closure = named.data.closure
HOST_CACHE = Path.home() / '.cargo'


def packet(name):
    """verify.py of another packet, for its harness table."""
    path = WI / name / 'verify.py'
    spec = importlib.util.spec_from_file_location(re.sub(r'\W', '_', name), path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    with contextlib.chdir(ROOT):  # some packets resolve paths against the repository root on import
        spec.loader.exec_module(module)
    sys.path.pop(0)
    return module


STEM = 'RE-006-node115-transport-4of4-dec24-'
WAVE1, WAVE2 = packet(STEM + 'data-wave1'), packet(STEM + 'data-wave2')
UNWIND2, UNWIND4, UNWIND5 = (packet(f'{STEM}unwind-wave{n}').HARNESSES for n in (2, 4, 5))
crate, remap = WAVE2.crate, WAVE2.remap


def cached(folder, *words):
    def make(out, env):
        closure.run(['cargo', '+1.95.0', 'build', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--target',
                     closure.TRIPLE, '--manifest-path', Path(folder) / 'Cargo.toml', *words],
                    dict(env, CARGO_HOME=str(HOST_CACHE), CARGO_TARGET_DIR=str(out)))
        return [Path(out) / closure.TRIPLE / 'release/deps']
    return make


def own(name):
    """A root of this packet; @WI@ in its manifests is the packet folder."""
    def make(out, env):
        root = out / 'probe'
        shutil.copytree(HERE / 'harness' / name, root)
        for path in [*sorted(root.rglob('Cargo.toml')), *sorted(root.rglob('*.rs'))]:
            path.write_text(path.read_text().replace('@WI@', str(WI)).replace('@ROOT@', str(ROOT)))
        return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS=remap(root)))]
    return make


def rustc(out, env, *words):
    closure.run(['rustc', '+1.95.0', '--target', closure.TRIPLE, '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Clinker=true', *words], env, out)


def shimmed(make):
    """Recipes that call rustc directly assume a Linux host. This puts a rustc in front of them that names the target
    and keeps the objects without linking, so that they also run on other hosts."""
    def build(out, env):
        real = shutil.which('rustc', path=env['PATH'])
        shim = out / 'shim/rustc'
        shim.parent.mkdir()
        shim.write_text(f"""#!/bin/sh
case "$1 $*" in
+*--target*|+*--print*|+*-V*) exec {real} "$@" ;;
+*) tool=$1; shift; exec {real} "$tool" --target {closure.TRIPLE} -Clinker=true "$@" ;;
*) exec {real} "$@" ;;
esac
""")
        shim.chmod(0o755)
        return make(out, dict(env, PATH=f"{shim.parent}:{env['PATH']}"))
    return build


def plain(folder, *words):
    """Another path remapping changes crate hashes and with them the codegen partition; this keeps the packet's flags."""
    return lambda out, env: [closure.cargo(folder, out, dict(env, RUSTFLAGS='-Csave-temps'), *words)]


def greeting(out, env):
    """placed-decoder/replay.py of RE-012-node115-transport-greeting-decode: its source text and pass list."""
    base = WI / 'RE-012-node115-transport-greeting-decode'
    deps, = cached(base)(out / 'target', dict(env, RUSTFLAGS='-Csave-temps'))
    text = (base / 'placed-decoder/replay.py').read_text()
    space = {'Path': Path, 'require': named.require, 'BASE': base, 'HERE': base / 'placed-decoder'}
    exec(text[text.index('FLAGS = '):text.index('def build(')], space)
    space['DECODE'] = ROOT / space['DECODE']
    (out / 'objects').mkdir()
    (out / 'scalar.rs').write_bytes((base / 'src/scalar.rs').read_bytes())
    (out / 'main.rs').write_text(space['source'](True))
    externs = [f'--extern={n}={next(sorted(deps.glob(f"lib{n}-*.rlib")))}'
               for n in ('net_utils', 'bincode_fork', 'tikv_jemallocator')]
    rustc(out, env, '--edition=2021', '--crate-name=greetings', '-Ccodegen-units=1', f'-Ldependency={deps}',
          f"-Ldependency={out / 'target/release/deps'}", *externs, *space['FLAGS'], '--emit=obj', '-o',
          out / 'objects/decoder.o', out / 'main.rs')
    return [out / 'objects']


def environment(home):
    """closure.py's environment. The jemalloc crate declares its C library as an external one instead of compiling it, so
    no C cross compiler is needed; nothing is linked, and no Rust object changes."""
    library = Path(home) / 'libjemalloc.so'
    library.touch()
    return dict(closure.environment(home), JEMALLOC_OVERRIDE=str(library))


LZ4 = 'lz4-locations'
# name -> (make, #115 windows, the build whose panic locations replace those of the crate release or stand-in used here)
HARNESSES = {
    LZ4: (own(LZ4), (), None),
    'frame-poll': (crate(WI / 'RE-006-i3911-transport-dec24-frame-poll/source'), (0x5ab4390, 0x5ab3a50), None),
    'timed': (WAVE2.HARNESSES['timed'][0], (0x2b7a290,), LZ4),
    'body': (WAVE2.HARNESSES['body'][0], (0x5ab5be0,), LZ4),
    'ip-semaphore': (UNWIND2['ip-semaphore'], (0x47710e0, 0x4774c50), None),
    'lz4-timing': (shimmed(UNWIND2['lz4-timing']), (0x47721f0,), None),
    'lz4-poll': (UNWIND4['lz4-poll'], (0x4784e90,), None),
    'traffic-poll': (UNWIND4['traffic-poll'], (0x4781880,), None),
    'tcp-reports': (WAVE1.BUILDS['tcp-reports'], (0x4781450,), None),
    'getters': (UNWIND5['getters'], (0x4785a10,), None),
    'sampler': (shimmed(UNWIND5['sampler']), (0x47855c0,), None),
    # The packet's 9 units split the wrapper differently for a cross build; 10 give the function of #115.
    'evm-decode': (plain(WI / 'RE-012-node115-transport-evm-decode', '--config', 'profile.release.codegen-units=10'),
                   (0x26ff830,), None),
    'greeting-decode': (greeting, (0x2ce1590,), None),
    'rate-charge': (cached(WI / 'RE-012-node115-rate-charge', '--bin', 'rate-charge'), (0x59db3a0,), None),
}
