"""Build the #115 Action dispatchers and their payload harnesses. No probe runs."""
import argparse
import fcntl
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = HERE.parent
TRIPLE = 'x86_64-unknown-linux-gnu'
RUST = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
SER = 'RE-010-alt-action-serializers'
DE = 'RE-010-alt-action-deserializers'
CARGO = ['cargo', '+1.95.0']
CRATES = {
    's': SER + '/harness',
    'd': DE + '/harness',
    'map': 'RE-010-i3912-l1map-iterator-drops',
    'len': 'RE-010-i3912-action-wire-len-guards-wave1',
    'voteclone': 'RE-001-node115-alt-vote-clones',
    'vote': 'RE-001-node115-alt-vote-ordering',
    'oldrmp': 'RE-010-i3912-action-serializers-rmp0814/harness',
    'direct': 'RE-010-i3912-direct-action-serializers/harness',
    'book': 'RE-008-alt-exchange-book-records/harness',
    'contains': 'RE-005-node115-l1map-two-level-contains/candidate',
    'errors': 'RE-005-node115-error-drop-glue/candidate',
    'limits': 'RE-010-i3924-action-dispatch-perp-dex-limits-wave3',
    'requests': 'RE-002-node115-deps-wave-requests',
    'clone': 'RE-005-i3912-action-clone/harness',
    'local': 'RE-005-node115-action-clone-local/harness',
    'multi': 'RE-009-i3923-action-wire-multisig-clone-115/harness',
}


def run(cmd, cwd=ROOT, **env):
    print(' '.join(map(str, cmd)).replace(str(ROOT), '.'), flush=True)
    subprocess.run(cmd, cwd=cwd, env=dict(os.environ, **env), check=True)


def cargo(dest, name, units, features='', bins=()):
    manifest = PACKETS / CRATES[name] / 'Cargo.toml'
    cfg = dict(CARGO_TARGET_DIR=str(dest), CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    flags = ['-j1', '--offline', '--locked', '--release']
    if name not in ('oldrmp', 'clone', 'local', 'multi'):
        flags += ['--target', TRIPLE]
    if name == 'multi':
        cmd = CARGO + ['rustc', *flags, '--manifest-path', str(manifest), '--lib',
                       '--', '-Csave-temps', '-Csymbol-mangling-version=v0']
        run(cmd, **cfg)
        return
    cfg['RUSTFLAGS'] = '-C save-temps'
    if features == 'v0':
        cfg['RUSTFLAGS'] += ' -C symbol-mangling-version=v0'
    elif features:
        flags.extend(['--features', features])
    for b in bins:
        flags.extend(['--bin', b])
    if name in ('s', 'd'):
        # Same Cargo dependency names and CGU merges as the packet being replayed.
        link = Path('/tmp/node115-re010-' + manifest.parents[1].name.removeprefix('RE-010-alt-'))
        with Path(str(link) + '.lock').open('a') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            link.symlink_to(ROOT)
            try:
                run(CARGO + ['build', *flags, '--manifest-path', link / manifest.relative_to(ROOT)], **cfg)
            finally:
                link.unlink()
    else:
        run(CARGO + ['build', *flags, '--manifest-path', manifest], **cfg)


def dispatch(out):
    """Reuse the independently authored Rust generators, compiling *only* the libraries."""
    writer = PACKETS / 'RE-010-i3912-action-serializer-match'
    gen = runpy.run_path(str(writer / 'generate.py'))
    for mode in ('spot', 'stream', 'borrow'):
        path = out / mode
        path.mkdir(parents=True)
        (path / 'serializer.rs').write_text(gen['source'](mode), encoding="utf-8")
        for k, name in [('SCHEMA', 'dispatch_model.rs'), ('VARIANTS', 'variants.rs')]:
            shutil.copyfile(gen[k], path / name)
        run(RUST + ['-Clto=thin', '--crate-name=serializer', '--crate-type=lib',
                    '--emit=obj,link', 'serializer.rs'], path)
    # These modules have similarly named imports. Load each generator by path.
    base = PACKETS / 'RE-010-i3912-multisig-payload-match'
    sys.path.insert(0, str(base))
    gen = runpy.run_path(str(base / 'generate.py'))
    single = runpy.run_path(str(PACKETS / 'RE-010-i3912-standalone-signer-match/source.py'))
    for name, code in [('multi', gen['source']()), ('single', single['source'](single['routes']()))]:
        path = out / name
        path.mkdir()
        (path / 'method.rs').write_text(code, encoding="utf-8")
        for k, fn in [('FALLBACK', 'fallback.rs'), ('SCHEMA', 'schema.rs')]:
            shutil.copyfile(gen[k], path / fn)
        run(RUST + ['--crate-name=method', '--crate-type=lib', '--emit=obj,link', 'method.rs'], path)
    path = out / 'weight'
    path.mkdir()
    weight = runpy.run_path(str(PACKETS / 'RE-010-node115-action-weight-dispatch/verify.py'))
    (path / 'weight.rs').write_text(weight['source'](), encoding="utf-8")
    run(RUST + ['--crate-name=wire', '--crate-type=lib', '--emit=obj', 'weight.rs'], path)
    path = out / 'seconds'
    path.mkdir()
    d = PACKETS / 'RE-010-node115-action-delay-seconds'
    sys.path.insert(0, str(d))
    runpy.run_path(str(d / 'verify.py'))['build'](path)
    src = PACKETS / 'RE-010-node115-action-logic-byte-matches/std_logic'
    path = out / 'logic'
    path.mkdir()
    run(RUST + ['--crate-name=e2b_lib', '--crate-type=lib', '-Clto=thin', src / 'e2b_lib.rs'], path)
    run(RUST + ['--crate-name=action_logic_std', '--extern', 'e2b_lib=libe2b_lib.rlib',
                '-Clto=thin', '-Csave-temps', src / 'main.rs'], path)


def cancellation(out):
    # The original library emits is_cancel last and adds four trailing CFI
    # nops. Put this existing method in a separate Rust module so it can
    # precede seconds in the same object, keeping both executable bodies.
    source = PACKETS / 'RE-010-node115-action-delay-seconds/dispatch.rs'
    text = source.read_text(encoding="utf-8")
    lo = text.index('#[inline(never)]\npub fn is_cancel')
    hi = text.index('#[inline(never)]\npub fn seconds')
    out.mkdir()
    (out / 'dispatch.rs').write_text(text[:lo] + 'pub mod cancel { use super::*;\n' +
                                      text[lo:hi] + '}\npub use cancel::is_cancel;\n' + text[hi:], encoding="utf-8")
    ext = out.parent / 'dispatch/seconds/libext.rlib'
    run(RUST + ['--emit=obj', '--crate-type=lib', '--extern', f'ext={ext}', '--crate-name=sec',
                '-Ccodegen-units=1', 'dispatch.rs'], out)


def readers(out, name):
    # Run the existing static Rust recipes under one CPU. For the MessagePack
    # and byte inputs reuse the *complete* Cargo dependencies of d-16 only.
    def recipe(tag):
        path = PACKETS / ('RE-005-' + tag) / 'build.sh'
        return (path.read_text(encoding="utf-8").replace('--jobs 5', '--jobs 1').replace('-threads=4', '-threads=1')
                .replace('CARGO_BUILD_JOBS=5', 'CARGO_BUILD_JOBS=1')
                .replace('p=$(dirname "$0")', 'p=' + str(path.parent.relative_to(ROOT))))
    if name == 'json':
        text = recipe('i3912-json-action-readers').replace('in upper lower ref', 'in upper ref')
    elif name == 'user':
        text = recipe('action-reader-4d8bd80').replace('for run in build repeat', 'for run in build')
    else:
        header = 'set -euo pipefail\nout=$1\ndeps=' + str((out.parent / 'd-16').relative_to(ROOT)) + '\n'
        if name == 'maps':
            # The archived full/ lock no longer resolves with the current
            # decoder. Reuse the locked d-16 dependencies for this source.
            deps = out.parent / 'd-16'
            target = deps / TRIPLE / 'release/deps'
            source = PACKETS / 'RE-005-i3912-decoders-unit-layouts/full/src/main.rs'
            out.mkdir()
            args = ['--crate-name=alt_action_harness', '--target', TRIPLE, '-Clto=thin',
                    '-Ccodegen-units=2', '-Csave-temps', '--out-dir', out,
                    '-L', f'dependency={target}', '-L', f'dependency={deps}/release/deps']
            for lib in ('serde', 'node115_alt_trading_action_deserialize', 'serde_json',
                        'rmp_serde', 'tikv_jemallocator'):
                path, = target.glob(f'lib{lib}-*.rlib')
                args += ['--extern', f'{lib}={path}']
            run(RUST + args + [source])
            return
        if name == 'outcome':
            raw = recipe('i3912-user-outcome-json')
            text = header + raw[raw.index('mkdir "$out"'):]
        elif name == 'partitions':
            raw = recipe('node115-action-drop-partitions')
            for units, variant in [('7', 'PR'), ('7', 'PDR'), ('7', 'R'),
                                   ('8', 'PR'), ('8', 'PDR'), ('6', 'R')]:
                dest = out / (units + variant)
                out.mkdir(exist_ok=True)
                subprocess.run(['bash', '-s', '--', dest.relative_to(ROOT),
                                (out.parent / 'd-16').relative_to(ROOT), units, variant],
                               input=raw, cwd=ROOT, text=True, check=True)
            return
        elif name == 'u8':
            path = 'research/work-items/RE-005-i3912-action-u8'
            raw = recipe('i3912-action-u8')
            text = header + 'p=' + path + '\n' + raw[raw.index('mkdir "$out"'):]
        else:
            path = 'research/work-items/RE-005-i3912-rmp-action-input'
            raw = recipe('i3912-action-decode-outlined')
            follow = recipe('i3912-rmp-action-input')
            text = (header + 'p=' + path + '\n' + raw[raw.index('mkdir "$out"'):] + '\n' +
                    follow[follow.index('mkdir "$out/input"'):])
    subprocess.run(['bash', '-s', '--', out.relative_to(ROOT)], input=text, cwd=ROOT, text=True, check=True)


def typed(out):
    """Only compile the existing EIP-712 test drivers. No application is run."""
    manifest = PACKETS / 'RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml'
    deps = out / 'cargo' / TRIPLE / 'release/deps'
    host = out / 'cargo/release/deps'
    run(CARGO + ['build', '-j1', '--manifest-path', manifest, '-p', 'ethers-core',
                 '-p', 'tikv-jemallocator', '-p', 'bytes', '--offline', '--locked', '--release',
                 '--target', TRIPLE], CARGO_TARGET_DIR=str(out / 'cargo'), RUSTFLAGS='-C save-temps')
    base = RUST + ['--target', TRIPLE]
    group = 'RE-005-i3912-eip712-'
    def ext(name, path):
        return ['--extern', f'{name}={path}']
    for name in ('type-builders', 'struct-hashes', 'struct-hash-fields', 'encode-digests', 'digest-wrappers'):
        here = out / name
        here.mkdir()
        folder = PACKETS / (group + name)
        with_fields = name not in ('type-builders', 'struct-hashes')
        args = ['-L', f'dependency={deps}', '-L', f'dependency={host}', '--out-dir', here]
        for lib in ('ethers_core', 'tikv_jemallocator', 'bytes'):
            if lib == 'bytes' and not with_fields:
                continue
            file, = deps.glob(f'lib{lib}-*.rlib')
            args += ext(lib, file)
        lib = base + ['-Ccodegen-units=8', '-Cembed-bitcode=yes', '--crate-type=rlib']
        if name != 'type-builders':
            run(lib + ['--crate-name=network', '--out-dir', here,
                       PACKETS / 'RE-010-node115-action-struct-hash/chain.rs'])
        if with_fields:
            run(lib + ['--crate-name=fields', *args, PACKETS / (group + 'struct-hash-fields/fields.rs')])
            args += ext('fields', here / 'libfields.rlib')
        if name != 'type-builders':
            args += ext('network', here / 'libnetwork.rlib') + ['-L', f'dependency={here}']
        source = folder if (folder / 'typed.rs').exists() else PACKETS / (group + 'struct-hash-bytes')
        run(lib + ['--crate-name=typed', *args, source / 'typed.rs'])
        run(base + ['-Clto=thin', '-Csave-temps', '--crate-name=e712drv', *args,
                    *ext('typed', here / 'libtyped.rlib'), folder / 'driver.rs'])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('out', type=Path)
    ap.add_argument('jobs', nargs='*')
    args = ap.parse_args()
    root = args.out.resolve()
    if not root.is_relative_to(ROOT / 'work'):
        raise ValueError('use a fresh subdirectory of work')
    root.mkdir(exist_ok=True, parents=True)
    os.environ.update(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1',
                      RAYON_NUM_THREADS='1', RUSTUP_TOOLCHAIN='1.95.0')
    jobs = args.jobs
    if not jobs:
        first = ['d-16', 'd-5', 's-24', 'dispatch']
        others = (HERE / 'builds.txt').read_text(encoding="utf-8").splitlines()
        jobs = first + [name for name in others if name not in first]
    for job in jobs:
        out = root / job
        if out.exists() or out.parent != root:
            raise ValueError(f'build directory must be new: {job}')
        print('build', job, flush=True)
        if job == 'dispatch':
            dispatch(out)
        elif job == 'family-rmp':
            manifest = PACKETS / 'RE-002-node115-serde-family-b/harness/Cargo.toml'
            # Upstream disables the linker even for native build scripts. On a
            # Linux host, only suppress the final link in the family_b_bin crate.
            run(CARGO + ['rustc', '--release', '--offline', '--locked', '--target', TRIPLE,
                         '--manifest-path', manifest, '-p', 'family_b_bin', '--bin', 'family_b_bin',
                         '--features', 'rmp,content', '--', '-Clinker=/usr/bin/true'],
                CARGO_TARGET_DIR=str(out), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
        elif job == 'typed':
            typed(out)
        elif job == 'cancel':
            cancellation(out)
        elif job in ('json', 'user', 'u8', 'rmp', 'outcome', 'maps', 'partitions'):
            readers(out, job)
        else:
            config, _, subset = job.partition('_only_')
            bins = tuple(subset.split('+')) if subset else ()
            parts = config.split('-', 2)
            cargo(out, *parts, bins=bins)
        if job == 's-24':
            # This Cargo build supplied the same allocator archive to later harnesses.
            archive, = out.glob(TRIPLE + '/release/build/tikv*/out/lib/libjemalloc_pic.a')
            os.environ['JEMALLOC_OVERRIDE'] = str(archive.resolve())
        print('complete', job, flush=True)


if __name__ == '__main__':
    main()
