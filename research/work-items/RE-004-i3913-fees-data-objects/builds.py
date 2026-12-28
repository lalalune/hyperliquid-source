#!/usr/bin/env python3
"""Compile the committed harnesses that match the fees functions, one at a time, and capture their data objects.

  builds.py OUT [TAG...]     results in OUT/caps/<tag>.pickle; OUT/target is deleted after each build

Sources are the committed ones of the packets named below. `copy` harnesses are copied to OUT and changed only as
listed: a vendored crate replaces a registry crate that is not in the local cache, or a type is renamed. Offline.
The probe is written here: `Location::caller()` at a given path, line and column.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').exists())
W, SRC = 'research/work-items/', str(ROOT / 'src')
Z = '/home/ubuntu/hl/code_Mainnet/z_vendor/'
KEYED, HOLD, NET = SRC + '/node115-risk-spot-keyed-refresh/vendor/', SRC + '/node115-risk-spot-hold-release/vendor/', SRC + '/net-utils/vendor/'
MAP = HOLD + 'indexmap-2.10.0'
INDEXMAP = f'indexmap = {{ path = "{MAP}" }}\n'
# Build and platform crates of the leaf harness that are not in the local cache in the locked version. cc compiles the C
# library, whose build script is not run here, and no compared function uses libc.
LOCK = 'version = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"'
OLDER = tuple(('Cargo.lock', LOCK % old, LOCK % new) for old, new in (
    (('1.15.0', '6bcc41d6ea6a5a81790848dd0b869637a838ca83a3947105d9d9e415cb25f915'),
     ('1.14.0', 'e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9')),
    (('0.2.192', '8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308'),
     ('0.2.191', '65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a'))))


def remap(path, name):
    return f'--remap-path-prefix={path}={Z}{name}'


CARGO = {   # tag: (manifest directory, extra rustflags, extra cargo arguments)
    'ser-wave1': (W + 'RE-001-node115-first-party-serialize-census/harness', '', ()),
    'ser-wave3': (W + 'RE-001-node115-first-party-serialize-wave3-census/harness', '', ()),
    'ser-wave4': (W + 'RE-001-node115-first-party-serialize-wave4-census/harness', '', ()),
    'ser-wave5': (W + 'RE-001-node115-first-party-serialize-wave5-census/harness', '', ()),
    'referrer-state-a': (W + 'RE-004-node115-fee-referrer-state/harness/a', '', ()),
    'referrer-state-c': (W + 'RE-004-node115-fee-referrer-state/harness/c', '', ()),
    'referrer-stage': (W + 'RE-004-fees-referrer-stage/harness', '-Ccodegen-units=3', ()),
    'net-fee-solvency': (W + 'RE-004-node115-solvency-byte-match', '', ()),
    'schedule-acceptance': (W + 'RE-004-fees-schedule-acceptance/harness', '-Ccodegen-units=16', ()),
    'perp-quote': (W + 'RE-004-node115-fees-perp-quote-exact/harness', '', ()),
    'trial-days': (W + 'RE-013-i3924-fee-trial-days-later/crate', '', ()),
    'owned-scaling': (W + 'RE-004-node115-owned-fee-scaling', '-Ccodegen-units=16', ()),
    'rolling-pair': (W + 'RE-004-fees-rolling-pair', '-Cllvm-args=-unswitch-threshold=200', ()),
    'daily-sweep': (W + 'RE-004-node115-daily-fee-sweep-twins', '', ()),
    'rayon-helper': (W + 'RE-004-node115-agy-fees-solvency-rayon-helper',
                     remap(KEYED + 'rayon-1.10.0', 'rayon') + ' ' + remap(NET + 'rayon-core-1.12.1', 'rayon-core'), ()),
}
COPY = {    # tag: (source directory, rustflags, cargo arguments, [(file, old, new)], text appended to Cargo.toml)
    'update-triplets': (W + 'RE-004-fees-update-triplets/harness', '-Ccodegen-units=16', (), (), INDEXMAP),
    'solvency-leaf': (W + 'RE-004-node115-fees-solvency-leaf/harness', '', ('--', '-Csymbol-mangling-version=v0', '-Ccodegen-units=8'),
                      OLDER, ''),
    'reassess': (W + 'RE-004-node115-fees-reassess/harness', remap(MAP, 'indexmap') + ' ' + remap(
                 SRC + '/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2', 'hashbrown-0.15.2'),
                 ('--', '-Csymbol-mangling-version=v0', '-Ccodegen-units=5', '--cfg', 'f0', '--cfg', 'f2', '--cfg', 'f3'), OLDER, ''),
    'open-order-row': (W + 'RE-004-node115-open-order-row', remap(MAP, 'indexmap'), (),
                       (('src/lib.rs', None, W + 'RE-009-node115-abci-signer-debit/debit.rs'),), '\n[patch.crates-io]\n' + INDEXMAP),
    'sub-builder': (W + 'RE-010-alt-trading-state-json-decoders/harness', '', (),
                    (('l/src/records.rs', 'BuilderShare', 'SubBuilder'),), ''),
}
O = ('-Copt-level=3', '-Coverflow-checks=yes')
THIN = ('-Clto=thin', '-Csave-temps')
SINGLE = {  # tag: (source file, rustc arguments)
    'open-order-cap': ('src/node115-fees/src/open_order_cap.rs', ('--crate-type=lib', '--edition=2021', '--emit=obj', *O)),
    'expecting': ('src/node115-first-party-byte-census/src/lib.rs', ('--crate-type=rlib', '--edition=2021', '--emit=obj', *O)),
    'debug-wave1': (W + 'RE-001-node115-first-party-debug-wave1-census/main.rs', ('--edition=2021', *O, *THIN)),
    'stream-e1': (W + 'RE-006-node115-stream-e1-thinlto-byte-matches/main.rs', ('--edition=2021', *O, *THIN)),
}
ROWS = {    # tag: (library harness, package, crates, [(source, extra flags)])
    'day-parent': (W + 'RE-004-node115-token-info-writers/harness', 'token_info_bin', ('serde', 'serde_json', 'chrono', 'tikv_jemallocator'),
                   W + 'RE-004-node115-agy-fees-day-parent/daily.rs', ('--crate-name=daily', '-Ccodegen-units=16')),
    'user-row': (W + 'RE-004-node115-token-info-writers/harness', 'token_info_bin',
                 ('serde', 'serde_json', 'chrono', 'tikv_jemallocator', 'rmp_serde'), W + 'RE-004-fees-user-row/user.rs',
                 ('--crate-name=user', '-Ccodegen-units=16', '-Csymbol-mangling-version=v0', '-Cllvm-args=-inline-threshold=200',
                  '-Cllvm-args=-inlinecold-threshold=120', '-Cllvm-args=-unswitch-threshold=150', '-Cllvm-args=-import-instr-limit=400')),
}
PROBE = (('l1/src/fees/compute.rs', 45, 42), ('l1/src/fees/fees.rs', 259, 57), ('l1/src/raw_vlm.rs', 17, 21),
         ('l1/src/scaled_vlm.rs', 16, 21))
TRIPLE = 'x86_64-unknown-linux-gnu'


def probe(folder):
    """One file per path. The call sits at the recorded line and column; everything before it is blank."""
    top = []
    for i, (path, line, column) in enumerate(PROBE):
        file = folder / path
        file.parent.mkdir(parents=True, exist_ok=True)
        text = '#[inline(never)] pub fn f() -> &\'static std::panic::Location<\'static> {'
        body = [text] + [''] * (line - 2) + [' ' * (column - 1) + 'std::panic::Location::caller()', '}', '']
        file.write_text('\n'.join(body), encoding="utf-8")
        top.append(f'#[path = "{path}"] pub mod m{i};')
    (folder / 'lib.rs').write_text('\n'.join(top) + '\n', encoding="utf-8")


def run(argv, cwd, env, log):
    done = subprocess.run([str(a) for a in argv], cwd=cwd, env=env, stdout=log, stderr=log)
    return done.returncode


def main():
    out, wanted = Path(sys.argv[1]).resolve(), sys.argv[2:]
    (out / 'caps').mkdir(parents=True, exist_ok=True)
    for tag in [*CARGO, *COPY, *SINGLE, *ROWS, 'probe']:
        if wanted and tag not in wanted or (out / 'caps' / f'{tag}.pickle').exists():
            continue
        if shutil.disk_usage(out).free < 600 << 20:
            sys.exit('under 600 MB of free disk; run again later for the remaining builds')
        target, start = out / 'target', time.time()
        shutil.rmtree(target, ignore_errors=True)
        objects = target / TRIPLE / 'release/deps'
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0', CARGO_NET_OFFLINE='true', RUSTFLAGS='-Csave-temps')
        rustc = ['rustc', '+1.95.0', '--target', TRIPLE, '-Clinker=/usr/bin/true']
        cargo = ['cargo', '+1.95.0', '--config', HERE / 'linux.toml', 'build', '--release', '--offline']
        with (out / f'{tag}.log').open('w') as log:
            if tag in CARGO:
                folder, flags, args = CARGO[tag]
                env['RUSTFLAGS'] += ' ' + flags
                code = run([*cargo, '--locked', *args], ROOT / folder, env, log)
            elif tag in COPY:
                folder, flags, args, edits, patch = COPY[tag]
                copy = out / 'source' / tag
                shutil.rmtree(copy, ignore_errors=True)
                shutil.copytree(ROOT / folder, copy)
                manifest = (copy / 'Cargo.toml').read_text(encoding="utf-8")
                for up in ('../../../../src/', '../../../src/'):
                    manifest = manifest.replace('"' + up, f'"{SRC}/')
                manifest = manifest.replace('"../../RE-', f'"{ROOT}/{W}RE-')
                (copy / 'Cargo.toml').write_text(manifest + patch, encoding="utf-8")
                for name, old, new in edits:
                    text = (copy / name).read_text(encoding="utf-8")
                    if old and old not in text:
                        raise SystemExit(f'{tag}: {name} changed')
                    (copy / name).write_text(text.replace(old, new) if old else text + '\n' + (ROOT / new).read_text(encoding="utf-8"), encoding="utf-8")
                env['RUSTFLAGS'] += ' ' + flags
                if '--' in args:             # flags for the last crate only
                    cargo[cargo.index('build')] = 'rustc'
                code = run([*cargo, *args], copy, env, log)
            elif tag in ROWS:
                folder, package, crates, source, flags = ROWS[tag]
                code = run([*cargo, '--locked', '-p', package], ROOT / folder, env, log)
                libs, extern = objects, []
                for name in crates:
                    file, = libs.glob(f'lib{name}-*.rlib')
                    extern += ['--extern', f'{name}={file}']
                objects = target / 'single'
                objects.mkdir(parents=True)
                code = run([*rustc, '--edition=2021', *O, *THIN, *flags, '-L', f'dependency={libs}', '-L',
                            f'dependency={target}/release/deps', *extern, source, '--out-dir', objects], ROOT, env, log)
            else:
                objects = target / 'single'
                objects.mkdir(parents=True)
                if tag == 'probe':
                    probe(target / 'probe')
                    cwd, source, args = target / 'probe', 'lib.rs', ('--crate-type=lib', '--edition=2021', '--emit=obj', *O)
                else:
                    (source, args), cwd = SINGLE[tag], ROOT
                args = [*args, '-o', objects / 'single.o'] if '--emit=obj' in args else [*args, '-o', objects / 'single']
                code = run([*rustc, *args, source], cwd, env, log)
        for file in target.rglob('*.bc'):
            file.unlink()
        print(tag, 'exit', code, f'{time.time() - start:.0f}s', flush=True)
        subprocess.run([sys.executable, '-B', str(HERE / 'objects115.py'), '--capture', tag, str(out), str(objects)], check=True)
        shutil.rmtree(target, ignore_errors=True)
    shutil.rmtree(out / 'source', ignore_errors=True)


if __name__ == '__main__':
    main()
