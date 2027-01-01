#!/usr/bin/env python3
"""Data named by transport functions of node #115, wave 6: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1, with imported.py of
RE-009-node115-storage-4of4-dec24-data-wave3.
"""
from pathlib import Path
import shutil
import sys

WI = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(WI / 'RE-009-node115-storage-4of4-dec24-data-wave3'))
import imported  # noqa: E402

data = imported.data
closure = data.closure
ID = 'node115-transport-4of4-data-wave6'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave6.json'


def crate(folder):
    return lambda out, env: [closure.cargo(folder, out, dict(env, RUSTFLAGS='-Csave-temps'))]


def native(build):
    """The build without its LLVM bitcode files, which some packets name like objects."""
    def make(out, env):
        folders = build(out, env)
        for path in {p for f in folders for p in sorted(Path(f).rglob('*.o'))}:
            if path.read_bytes()[:4] != b'\x7fELF':
                path.unlink()
        return folders
    return make


def factory(out, env):
    """The four commands of verify.py of RE-006-i3911-transport-dec24-rw-action-factory, without its linker call."""
    source = out / 'source'
    shutil.copytree(WI / 'RE-006-i3911-transport-dec24-rw-action-factory/source', source)
    (source / 'out').mkdir()
    rustc = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
             '-Coverflow-checks=yes', '-L', 'out', '--out-dir', 'out']
    library = [*rustc, '--crate-type=rlib', '-Clinker-plugin-lto', '-Ccodegen-units=16']
    base, observer = ('--extern', 'base=out/libbase.rlib'), ('--extern', 'observer=out/libobserver.rlib')
    closure.run([*library, 'base.rs'], env, source)
    closure.run([*library, 'observer.rs'], env, source)
    closure.run([*library, *base, *observer, 'locks.rs'], env, source)
    closure.run([*rustc, '-Clto=thin', '-Csave-temps', '-Clinker=true',
                 '--extern', 'locks=out/liblocks.rlib', 'main.rs'],
                env, source)
    return [source / 'out']


HARNESSES = {
    'named-fields': (native(crate(HERE / 'harness/named-fields')), r'named_fields', (0x4771750, 0x4781f10, 0x53caf10)),
    'action-factory': (native(factory), r'main', (0x4772530,)),
    'tracker': (native(crate(WI / 'RE-012-i3911-rate-buckets-tracker-load-477dea0/harness')), '.*', (0x477dea0,)),
    'rate-buckets': (native(crate(WI / 'RE-012-i3911-rate-buckets-new-4784130/harness')), '.*', (0x4784130,))}


def dependency(row):
    """The digit table of itoa, a panic text of core and a closure vtable of std's Once; the rest has no tag."""
    if row['address'] == 0x7e1b20:
        return 'vendored-crates'
    if 'called `Result::unwrap()`' in row['text']:
        return 'rust-core'
    names = ' '.join(row['names'])
    return 'rust-std' if 'Once15call_once' in names else 'vendored-crates' if 'anyhow..Error' in names else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
