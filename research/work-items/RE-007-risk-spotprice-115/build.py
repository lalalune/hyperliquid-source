"""Rebuild the #115 selector, product and map helpers entirely offline."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path.cwd().resolve()
HERE = Path(__file__).resolve().parent
BOOK = ROOT / 'src/node115-risk-book-chain'
ASSETS = ROOT / 'research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src'
VENDOR = ROOT / 'src/node115-risk-spot-hold-release/vendor'
RESERVE = ROOT / 'src/node115-risk-spot-hold-reserve/vendor'
TARGET_VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'
RUST = ['rustc', '+1.95.0']
OPTIONS = ['--edition=2021', '-Copt-level=3', '-Ccodegen-units=1', '-Coverflow-checks=yes']


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f'expected a unique source marker: {old!r}')
    return text.replace(old, new)


def stage(directory):
    """Use the prior MIT metadata module for its source coordinates and two accessors."""
    src = directory / 'l1/src'
    src.mkdir(parents=True)
    shutil.copyfile(HERE / 'route.rs', src / 'route.rs')
    shutil.copyfile(HERE / 'fixture.rs', src / 'fixture.rs')
    shutil.copyfile(BOOK / 'src/main.rs', src / 'book.rs')
    shutil.copyfile(ASSETS / 'product.rs', src / 'product.rs')
    previous = (ASSETS / 'spot_meta.rs').read_text(encoding="utf-8")
    # Keep the reported Location at 119:33. The explicit length test is
    # the reconstruction change. Indexing occurs only on the valid branch.
    current = replace_once(previous, '''#[inline]
pub fn token<T>(token_infos: &Vec<T>, i: usize) -> &T {
        token_infos.get(i)     .unwrap()''', '''#[inline(always)]
pub fn token<T>(v: &Vec<T>, i: usize) -> &T {
    (i < v.len()).then(||&v[i]).unwrap()''')
    (src / 'spot_meta.rs').write_text(current, encoding="utf-8")
    return src


def dependencies(directory):
    """Build the upstream libraries under the book-chain lock, with hashbrown 0.15.2."""
    cargo = directory / 'deps'
    (cargo / 'src').mkdir(parents=True)
    shutil.copyfile(BOOK / 'src/main.rs', cargo / 'src/main.rs')
    # Absolute out-of-workspace patch paths change Cargo's crate metadata
    # and can reverse the two get_index_of sections in .eh_frame.
    vendor = cargo / 'vendor'
    for source in (RESERVE / 'hashbrown-0.15.2', VENDOR / 'indexmap-2.10.0', VENDOR / 'equivalent-1.0.2'):
        shutil.copytree(source, vendor / source.name)
    prefix = '../node115-risk-spot-hold-release/vendor'
    manifest = replace_once((BOOK / 'Cargo.toml').read_text(encoding="utf-8"), prefix + '/hashbrown-0.15.4',
                            'vendor/hashbrown-0.15.2').replace(prefix, 'vendor')
    (cargo / 'Cargo.toml').write_text(manifest, encoding="utf-8")
    shutil.copyfile(BOOK / 'Cargo.lock', cargo / 'Cargo.lock')
    flags = [f'--remap-path-prefix=vendor/hashbrown-0.15.2={TARGET_VENDOR}/hashbrown-0.15.2',
             f'--remap-path-prefix=vendor/indexmap-2.10.0={TARGET_VENDOR}/indexmap']
    env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags),
               CARGO_HOME=str(cargo / 'empty-home'), CARGO_TARGET_DIR=str(cargo / 'target'))
    cmd = ['cargo', '+1.95.0', '--offline', '--quiet']
    subprocess.run([*cmd, 'update', '-p', 'hashbrown', '--precise', '0.15.2'],
                   cwd=cargo, env=env, check=True)
    assert (cargo / 'Cargo.lock').read_text(encoding="utf-8") == replace_once(
        (BOOK / 'Cargo.lock').read_text(encoding="utf-8"), 'version = "0.15.4"', 'version = "0.15.2"')
    subprocess.run([*cmd, 'build', '-j1', '--locked', '--release', '-p', 'indexmap'],
                   cwd=cargo, env=env, check=True)
    deps = cargo / 'target/release/deps'
    library, = deps.glob('libindexmap-*.rlib')
    return ['-L', f'dependency={deps}', '--extern', f'indexmap={library}']


def compile_route(directory, test=False, baseline=False):
    src = stage(directory)
    deps = dependencies(directory)
    args = [*RUST, *OPTIONS, *deps, 'l1/src/route.rs']
    subprocess.run([*args, '--emit=obj', '-o', 'route.o'], cwd=directory, check=True)
    if test:
        subprocess.run([*args, '--test', '-o', 'cases'], cwd=directory, check=True)
        subprocess.run(['./cases', '--test-threads', '1'], cwd=directory, check=True)
    inputs = {str(path.relative_to(directory)): sha256(path.read_bytes()).hexdigest()
              for path in [*sorted(src.glob('*.rs')), directory / 'deps/Cargo.lock']}
    if baseline:
        # The same reader boundary, layout and dependencies, changing just token access.
        shutil.copyfile(ASSETS / 'spot_meta.rs', src / 'spot_meta.rs')
        subprocess.run([*args, '--emit=obj', '-o', 'before.o'], cwd=directory, check=True)
    return inputs
