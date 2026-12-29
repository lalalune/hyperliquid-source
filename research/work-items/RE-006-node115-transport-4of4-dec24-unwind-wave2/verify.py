#!/usr/bin/env python3
"""Unwind records of further transport windows of node #115, rebuilt with their packets' own sources.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT, run = closure.WI, closure.ROOT, closure.run
WINDOWS = {
    0x2503400: 'ip-semaphore', 0x47702e0: 'ip-semaphore', 0x47710e0: 'ip-semaphore',
    0x4771660: 'ip-semaphore', 0x47849c0: 'ip-semaphore', 0x5ab2500: 'ip-semaphore',
    0x2b7a0b0: 'async-greeting', 0x2ced620: 'async-greeting', 0x5ab25f0: 'async-greeting',
    0x5ab3a50: 'async-greeting', 0x5ab5b50: 'async-greeting', 0x5ab6ce0: 'chunk-write',
    0x4761430: 'alert', 0x4770c90: 'lock-profiles', 0x47721f0: 'lz4-timing', 0x47812c0: 'tcp-stream-polls',
    0x59db700: 'rate-buckets', 0x59db990: 'rate-buckets', 0x567bc40: 'lock-drop', 0x5a5ba50: 'forward-capture',
    0x4e44fd0: 'blocking', 0x4e45700: 'blocking', 0x4e462b0: 'blocking', 0x4e465a0: 'blocking', 0x4e46b50: 'blocking',
    0x4e47060: 'blocking', 0x4e47570: 'blocking', 0x4e47ca0: 'blocking', 0x4e483d0: 'blocking', 0x4e48760: 'blocking',
    0x4e49110: 'blocking', 0x4e49490: 'blocking', 0x4e4a1e0: 'blocking'}


def only(folder, name):
    found = sorted(Path(folder).glob(f'lib{name}-*.rlib'))
    closure.require(len(found) == 1, f'one {name} rlib in {folder}')
    return found[0]


def crate(name, flags=''):
    return lambda out, env: [closure.cargo(HERE / 'harness' / name, out, dict(env, RUSTFLAGS=flags) if flags else env)]


def alert(out, env):
    env = dict(env, RUSTFLAGS='-Csymbol-mangling-version=v0')
    return [closure.cargo(WI / 'RE-002-node115-config-median-user-state-readers/harness', out, env,
                          '-p', 'config_probe', '--features', 'alert')]


def blocking(out, env):
    """lib.rs and driver.rs of the three maybe_block_in_place packets, with the flags of their verify.py."""
    deps = closure.cargo(HERE / 'harness/blocking', out / 'deps', env, '-p', 'tokio')
    stem, folders = 'RE-012-i3911-net-utils-maybe-block-in-place-wave', []
    for packet, shape in [('RE-012-i3911-rwlock-maybe-block-in-place', None), (stem + '2', None),
                          *((stem + '3', f'shape_{n}') for n in (1232, 1364, 1368, 1447))]:
        folder = out / f'{packet}-{shape}'
        folder.mkdir()
        flags = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Ccodegen-units=4', '-Coverflow-checks=yes',
                 '-Csave-temps', '--out-dir', folder, '-L', f'dependency={deps}']
        cfg = ['--cfg', shape, '--check-cfg', 'cfg(shape_1232, shape_1364, shape_1368, shape_1447)'] if shape else []
        run([*flags, '--crate-name=blocking', '--crate-type=rlib', *cfg, '-Cembed-bitcode=yes',
             '-Crelocation-model=pie', '--extern', f"tokio={only(deps, 'tokio')}", WI / packet / 'lib.rs'], env, folder)
        run([*flags, '--crate-name=driver', '-Clto=thin', '--extern', f'blocking={folder}/libblocking.rlib',
             WI / packet / 'driver.rs'], env, folder)
        folders.append(folder)
    return folders


def lz4_timing(out, env):
    """The locks probe of RE-012-node115-rw-observers: its build.py takes the dependency rlibs from cargo's messages."""
    deps = closure.cargo(HERE / 'harness/lz4-timing', out / 'deps', env)
    rows = [{'reason': 'compiler-artifact', 'target': {'name': name}, 'filenames': [str(only(deps, name))]}
            for name in ('node115_base', 'chrono', 'parking_lot', 'tikv_jemallocator')]
    (out / 'messages.json').write_text('\n'.join(map(json.dumps, rows)) + '\n', encoding="utf-8")
    # Its last step links the probe; the objects are written before that and jemalloc is only declared here.
    linker = out / 'bin/cc'
    linker.parent.mkdir()
    linker.write_text('#!/bin/sh\nexit 0\n', encoding="utf-8")
    linker.chmod(0o755)
    run([sys.executable, '-B', WI / 'RE-012-node115-rw-observers/build.py', out / 'messages.json', out / 'exact'],
        dict(env, PATH=f"{linker.parent}:{env['PATH']}"))
    return [out / 'exact']


def lock_drop(out, env):
    """Copy of RE-012-node115-rw-tracking-ctor with the sources of RE-012-i3911-lock-drop, as its build.sh does."""
    base, probe = WI / 'RE-012-node115-rw-tracking-ctor', out / 'probe'
    shutil.copytree(HERE / 'harness/lock-drop', probe)
    for name in ('boundary', 'model', 'src'):
        shutil.copytree(base / name, probe / name)
    for manifest in (probe / 'model/Cargo.toml', probe / 'Cargo.toml'):
        relative = os.path.relpath(ROOT / 'src', manifest.parent)
        text = manifest.read_text(encoding="utf-8").replace('../../../../src/', relative + '/', 1) if manifest.parent.name == 'model' \
            else manifest.read_text(encoding="utf-8").replace('@ROOT@', str(ROOT))
        manifest.write_text(text, encoding="utf-8")
    with (probe / 'boundary/src/lib.rs').open('a') as lib:
        lib.write((WI / 'RE-012-i3911-lock-drop/guard.rs').read_text(encoding="utf-8"))
    shutil.copyfile(WI / 'RE-012-i3911-lock-drop/lock.rs', probe / 'src/main.rs')
    return [closure.cargo(probe, out / 'target', env)]


def forward_capture(out, env):
    """The forward probe of RE-012-i3911-forward-capture, with the commands of its build.sh."""
    deps = closure.cargo(WI / 'RE-012-i3911-a-frame-send', out / 'deps', env)
    probe = WI / 'RE-012-i3911-forward-capture'
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Coverflow-checks=yes', '-Clto=thin', '-Copt-level=3',
             f'-Ldependency={deps}', f"--extern=tokio={only(deps, 'tokio')}", '--cap-lints=allow', f'--out-dir={out}']
    for name, source in (('messages', 'RE-008-node115-consensus-identity-batch-17/source/messages.rs'),
                         ('links_up', 'RE-008-node115-consensus-composite-drop-5a5ba50/links-up/src/lib.rs')):
        run([*flags, '-Ccodegen-units=2', '--crate-type=rlib', f'--crate-name={name}', WI / source], env, out)
    run([*flags, '-Ccodegen-units=6', '-Csave-temps', '-Cllvm-args=-inline-threshold=225', '-Cllvm-args=-force-import-all',
         '--crate-type=bin',
         '--crate-name=probe', f"--extern=tikv_jemallocator={only(deps, 'tikv_jemallocator')}",
         f'--extern=messages={out}/libmessages.rlib', f'--extern=links_up={out}/liblinks_up.rlib',
         f'-Clinker={closure.LINKER}', probe / 'forward.rs'], env, out)
    return [out]


HARNESSES = {name: crate(name) for name in
             ('async-greeting', 'chunk-write', 'lock-profiles', 'tcp-stream-polls', 'rate-buckets')}
HARNESSES.update({'ip-semaphore': crate('ip-semaphore', '--cfg node115_observer_layout'), 'alert': alert,
                  'blocking': blocking, 'lz4-timing': lz4_timing, 'lock-drop': lock_drop,
                  'forward-capture': forward_capture})

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
