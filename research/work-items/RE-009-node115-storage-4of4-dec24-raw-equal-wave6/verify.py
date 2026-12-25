#!/usr/bin/env python3
"""Blind placement of two storage windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in known.py; build, records and command line are those of raw_equal.py of the first transport wave.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import known  # noqa: E402

closure = known.raw_equal.closure
known.KNOWN = {r'TableuyE7row_key': 0x57c48f0, r'5clock7utc_now$': 0x1629690, r'7rocksdb\w*3RawE5write': 0x58287c0,
               r'Arc\$LT\$T\$C\$A\$GT\$9drop_slow': 0x1697b60}
known.alone.ROLES.update({r'3row6record': 'rolling record writer', r'9Serialize9serialize': 'blockandreceipts messagepack',
                          r'13drop_in_place': 'blockandreceipts drop'})


def rustc(out, env, units, *args):
    closure.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                 f'-Ccodegen-units={units}', '-L', str(out), '--out-dir', str(out), *map(str, args)], env, out)


def route(out, env):
    """harness/: an upstream crate, the routes in four codegen units, and a program that links them."""
    crates = []
    for name in ('up', 'routes'):
        rustc(out, env, 4, '--crate-type=rlib', '-Clinker-plugin-lto', *crates, HERE / f'harness/{name}.rs')
        crates += ['--extern', f'{name}={out}/lib{name}.rlib']
    rustc(out, env, 4, '--crate-type=bin', '--crate-name=app', '-Clto=thin', '-Csave-temps',
          '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', *crates, HERE / 'harness/main.rs')
    return [out]


def block(out, env):
    """The harness of RE-009-i3910-storage-dec24-block-write, by its own build steps, without its source controls."""
    path = HERE.parent / 'RE-009-i3910-storage-dec24-block-write/verify.py'
    spec = importlib.util.spec_from_file_location('block_write', path)
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    (out / 'cargo').mkdir()
    deps = source.serializer(out / 'cargo')  # its own empty CARGO_HOME
    found = ['-L', deps]
    for name in ('rmp_serde', 'serde'):
        library, = deps.glob(f'lib{name}-*.rlib')
        found += ['--extern', f'{name}={library}']
    build = out / 'app'
    build.mkdir()
    for name in ('table', 'row'):
        source.rustc(build, '2021', '--crate-type=rlib', f'--crate-name={name}', '-Clinker-plugin-lto',
                     '-Ccodegen-units=16', *found, path.parent / f'harness/{name}/src/lib.rs')
        found += ['--extern', f'{name}={build}/lib{name}.rlib']
    source.rustc(build, '2021', '--crate-type=bin', '--crate-name=app', '-Clto=thin', '-Csave-temps',
                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '-L', build, *found, path.parent / 'harness/app/main.rs')
    return [build]


HARNESSES = {'route': (route, 'app'), 'block': (block, 'app')}
WINDOWS = {0x2ddea30: ('route', None, None), 0x5828a30: ('block', None, None)}

if __name__ == '__main__':
    sys.exit(known.raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
