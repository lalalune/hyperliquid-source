# SPDX-License-Identifier: MIT
"""Small offline specialization of the profiled-reads-01 harness. Run from repository root."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/i3922-step2-b'
READS = Path('research/work-items/RE-012-node115-profiled-reads-01')
H = READS / 'harness'
ACCESS = Path('research/work-items/RE-004-i3908-b14-token-users-and-pairs/harness/l1/src/spot_meta.rs')
SENDER = Path('src/evm-rpc/src/system_tx.rs')
BUILDER = Path('research/work-items/RE-011-i3922-system-tx-builder-115')
BASE = 'b796ac147b2f6bf74a207912dc972869861e0ea7'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def historical(path):
    # A later registration can change metadata of a sibling. Reuse the
    # recorded input from the original local commit if the file has drifted.
    expected = json.loads((P / 'inputs.json').read_text(encoding="utf-8"))[str(path)]
    raw = path.read_bytes() if path.is_file() else b''
    if sha(raw) != expected:
        raw = subprocess.check_output(['git', 'show', f'{BASE}:{path}'],
                                      env=dict(os.environ, GIT_NO_LAZY_FETCH='1'))
        assert sha(raw) == expected, path
    return raw


def check_inputs():
    if ROOT != Path.cwd() or not __debug__:
        raise SystemExit('run from repository root with assertions on')
    for path, digest in json.loads((P / 'inputs.json').read_text(encoding="utf-8")).items():
        if Path(path) in (READS / 'cases.json', READS / 'records.json', SENDER):
            historical(Path(path))
        elif sha(Path(path).read_bytes()) != digest:
            raise SystemExit(f'input changed: {path} (see base {BASE})')


def prepare(out):
    """Keep depth for vendored relative paths. No allocator or C build is required."""
    h = out / 'harness'
    (h / 'src').mkdir(parents=True)
    (h / 'l1/src').mkdir(parents=True)
    manifest = (H / 'Cargo.toml').read_text(encoding="utf-8").splitlines()
    trimmed = [s.replace('path="sampler"', 'path="l1"') for s in manifest
               if not s.startswith(('cc =', 'shlex =', 'find-msvc-tools =', 'tikv-'))]
    # Use package paths inside the temporary workspace. External path IDs
    # otherwise make the emitted Rust symbols depend on the checkout root.
    (h / 'vendor').symlink_to(ROOT / 'src/net-utils/vendor', target_is_directory=True)
    trimmed = [s.replace('../../../../src/net-utils/vendor/', 'vendor/') for s in trimmed]
    (h / 'Cargo.toml').write_text('\n'.join(trimmed) + '\n', encoding="utf-8")
    blocks = (H / 'Cargo.lock').read_text(encoding="utf-8").split('[[package]]')
    drop = ('cc"', 'shlex"', 'find-msvc-tools"', 'tikv-')
    keep = [s for s in blocks if not s.startswith(tuple('\nname = "' + name for name in drop))]
    (h / 'Cargo.lock').write_text('[[package]]'.join(keep).replace(' "tikv-jemallocator",\n', ''), encoding="utf-8")
    shutil.copyfile(H / 'src/lock.rs', h / 'src/lock.rs')
    shutil.copyfile(H / 'sampler/Cargo.toml', h / 'l1/Cargo.toml')
    lib = (H / 'sampler/src/lib.rs').read_text(encoding="utf-8")
    (h / 'l1/src/lib.rs').write_text(lib + '\nmod spot_meta;\npub use spot_meta::*;\n', encoding="utf-8")
    # Keep the established token accessor's diagnostic coordinates. Concretize it
    # across the crate boundary so its bounds check survives until ThinLTO.
    access = ACCESS.read_text(encoding="utf-8").splitlines()[117:120]
    access[0] = 'pub fn token(token_infos: &Vec<Token>, i: usize) -> &Token {'
    meta = (P / 'meta.rs').read_text(encoding="utf-8").splitlines()
    (h / 'l1/src/spot_meta.rs').write_text('\n'.join(meta + [''] * (117 - len(meta)) + access) + '\n', encoding="utf-8")
    source = historical(SENDER).decode()
    prefix = source[source.index('pub const ERC20_SYSTEM_ADDRESS_PREFIX'):source.index('/// Exact 16-byte')]
    encode = source[source.index('pub const fn erc20_system_address'):source.index('/// Encode ABI calldata')]
    (h / 'src/address.rs').write_text(prefix + encode, encoding="utf-8")
    shutil.copyfile(P / 'lookup.rs', h / 'src/main.rs')
    return h


def compile_probe(out, h, test=False):
    env = dict(os.environ, TMPDIR=str(out), CARGO_HOME=str(out / 'cargo'), CARGO_NET_OFFLINE='true',
               CARGO_BUILD_JOBS='1', CARGO_INCREMENTAL='0', RUSTUP_OFFLINE='1', RUSTFLAGS='')
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    env.pop('RUSTC_WRAPPER', None)
    cmd = ['cargo', '+1.95.0', 'test' if test else 'rustc', '--offline', '--locked', '-j1',
           '--manifest-path', str(h / 'Cargo.toml'), '--target-dir', str(out / 'target')]
    if test:
        testfile = h / 'src/cases.rs'
        shutil.copyfile(P / 'cases.rs', testfile)
        with (h / 'src/main.rs').open('a') as f:
            f.write('\n#[cfg(test)] mod cases;\n')
        cmd.extend(['--', '--test-threads=1', '--nocapture'])
    else:
        # Preserve the two small post-ThinLTO codegen inputs before rustc
        # removes them, without writing a linked executable or std objects.
        collect = out / 'collect'
        (out / 'obj').mkdir(exist_ok=True)
        collect.write_text('''#!/bin/sh
set -eu
for f do
    case "$f" in
        *profiled_reads*.profiled_reads*.rcgu.o|*profiled_reads*.sampler-*.rcgu.o)
            cp "$f" "$TMPDIR/obj/" ;;
    esac
done
''', encoding="utf-8")
        collect.chmod(0o700)
        cmd.extend(['--release', '--', '-Csymbol-mangling-version=v0', '-Clinker=' + str(collect)])
    return subprocess.run(cmd, check=True, env=env, stdout=subprocess.PIPE, text=True).stdout


def scratch():
    W.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=W)
