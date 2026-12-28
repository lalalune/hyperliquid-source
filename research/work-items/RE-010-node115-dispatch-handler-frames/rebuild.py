"""RE-010 #3924. Build the selected #115 handler witnesses offline."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/dispatch-handler-frames'
COLLECT = ITEMS / 'RE-010-node115-action-dispatch-unwind-ledger/collect.py'
DEX = ITEMS / 'RE-010-i3924-action-dispatch-dex-name-keys-wave2'
REFS = {'set_user': 'set-referrer', 'register_user': 'referral-code'}
RUST = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
DIRECT = ITEMS / 'RE-001-node115-l1-direct-link'
LINES = ITEMS / 'RE-001-i3906-line-serializer-targets'
SPOT = ITEMS / 'RE-010-node115-dispatch-high-system-spot-send'
SCOPES = {'scope': 'asset-scopes', 'groups': 'group-router'}
PACKETS = [
    'RE-002-node115-l1map-keys-collect build.sh',
    'RE-004-i3908-p02l-journal-writer census.py --rebuild',
    'RE-010-node115-override-layout --rebuild',
    'RE-010-node115-reduction-classifier --rebuild',
    'RE-010-node115-trailing-stop-handler --rebuild --deps work/l1-direct-link/deps/release/deps',
    'RE-001-i3917-action-dispatch-error-vec --build',
]


def run(*args, cwd=WORK, **kwargs):
    subprocess.run(args, cwd=cwd, check=True, **kwargs)


def selectors():
    """Compare local and cross-crate lookup and single and paired referrer wrappers."""
    WORK.mkdir(parents=True, exist_ok=True)
    source = (DEX / 'dex_name_keys.rs').read_text(encoding="utf-8")
    start = source.index('#[repr(u16)]')
    end = source.index('#[inline(never)]\nfn btree_insert')
    keys = source[:start].replace('use std::hint::black_box;', 'use lookup::*;')
    keys += source[end:source.index('#[cfg(test)]')]
    flags = [*RUST, '-Ccodegen-units=1']
    lib = ['--crate-name=dex_name_keys', '--crate-type=lib', '--emit=obj']
    run(*flags, *lib, DEX / 'dex_name_keys.rs', '-o', 'baseline.o')
    (WORK / 'keys.rs').write_text(keys, encoding="utf-8")
    run(*flags, '--crate-type=rlib', HERE / 'lookup.rs')
    run(*flags, *lib, '--extern', 'lookup=liblookup.rlib', 'keys.rs', '-o', 'keys.o')
    # Run boundary cases against the separate lookup and unchanged selector functions.
    (WORK / 'tests.rs').write_text(keys + (HERE / 'cases.rs').read_text(encoding="utf-8"), encoding="utf-8")
    run(*flags, '--cfg', 'test', '--crate-type=rlib', HERE / 'lookup.rs', '-o', 'libcases.rlib')
    run(*flags, '--test', '--extern', 'lookup=libcases.rlib', 'tests.rs', '-o', 'tests')
    run('./tests')
    paired = '#![no_std]\n'
    for symbol, packet in REFS.items():
        path = ITEMS / f'RE-010-node115-{packet}-source/inner-wrappers/nested.rs'
        run(*RUST, '--crate-type=lib', '--emit=obj', path, '-o', symbol + '.o')
        text = path.read_text(encoding="utf-8").replace('#![no_std]\n', '')
        text = text.replace('#[no_mangle]', f'#[export_name="{symbol}"]')
        paired += 'pub mod ' + symbol + ' {\n' + text + '}\n'
    (WORK / 'both.rs').write_text(paired, encoding="utf-8")
    run(*RUST, '--crate-type=lib', '--emit=obj', 'both.rs')
    delegate = ITEMS / 'RE-008-staking-token-delegate'
    flags = runpy.run_path(str(delegate / 'verify.py'))['FLAGS']
    run('rustc', '+1.95.0', *flags, '--emit=obj', delegate / 'delegate.rs', '-o', 'delegate.o')


def linked():
    for packet in SCOPES.values():
        directory = ITEMS / ('RE-010-node115-dispatch-low-' + packet)
        verifier = runpy.run_path(str(directory / 'verify.py'))
        run(*verifier['v'].BUILD, cwd=directory, env=dict(os.environ, CARGO_HOME=str(WORK / 'home'),
                                                         CARGO_TARGET_DIR=str(WORK / 'scope-target')))
    v = runpy.run_path(str(SPOT / 'verify.py'))
    with v['compiler'](SPOT) as (folder, cmd):
        run(*cmd, v['BRANCH'], cwd=folder)
        shutil.copyfile(folder / 'trial', WORK / 'send')


def serializers():
    # Only the retained build of the original line probe is needed for these two bodies.
    sys.path.insert(0, str(LINES))
    import compiler
    import program
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        out = Path(tmp)
        probe = compiler.q.stream.prepare(out)
        compiler.integer_calls(probe)
        compiler.prepare(probe)
        libs = compiler.libraries(out, probe, 'private')
        live = program.link(probe, libs, out / 'retained')
        (WORK / 'lines').mkdir(exist_ok=True)
        for obj in live.glob('hl.node.*.o'):
            shutil.copyfile(obj, WORK / 'lines' / obj.name)


def rebuild():
    os.environ.update(CARGO_NET_OFFLINE='true', RUSTUP_TOOLCHAIN='1.95.0')
    os.environ.setdefault('CARGO_BUILD_JOBS', '4')
    os.chdir(ROOT)
    selectors()
    run('bash', DIRECT / 'build.sh', cwd=ROOT)
    result = subprocess.check_output([sys.executable, '-B', DIRECT / 'check_link.py'], cwd=ROOT)
    if result != (DIRECT / 'offline.log').read_bytes():
        raise ValueError('direct link log drift')
    runpy.run_path(str(COLLECT))['collect'](PACKETS)
    linked()
    serializers()


if __name__ == '__main__':
    rebuild()
