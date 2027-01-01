"""Compose only the storage drop projection. All compilation is offline."""
import hashlib
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3910-step2-a'
ITEMS = HERE.parent
RUST = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes']
ANYHOW = ROOT / 'src/node115-base/vendor/anyhow-1.0.86'
ONCE = ROOT / 'src/node115-db/vendor/once_cell-1.21.4'
SHIM = ITEMS / 'RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs'
TX = ITEMS / 'RE-011-evm-tx-collect-1768fe0/transactions.rs'
BLOCK = ITEMS / 'RE-011-node115-evm-block-node-176cc20/harness/hlevm/src/lib.rs'
ROW = ITEMS / 'RE-011-evm-archive-row-drop-230e6e0/roots.rs'
READER = ROOT / 'src/node115-db/archive-block/async_reader.rs'
PRIOR = ITEMS / 'RE-009-node115-i3910-pair-b/verify.py'
POLL = ITEMS / 'RE-009-i3910-point-task/census.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    files = [TX, SHIM, BLOCK, ROW, READER, PRIOR, POLL, HERE/'point.rs', HERE/'cases.rs',
             HERE/'build.py', ROOT/'tools/byte_progress.py']
    pins = {str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in files}
    for crate in (ANYHOW, ONCE):
        digest = hashlib.sha256()
        for f in sorted((crate/'src').rglob('*')):
            if f.is_file():
                digest.update(f.relative_to(crate).as_posix().encode() + b'\0')
                digest.update(hashlib.sha256(f.read_bytes()).digest())
        pins[str(crate.relative_to(ROOT)/'src')] = digest.hexdigest()
    return pins


def compose(out):
    # Give the opaque leading 64 bytes a two-state niche for Result::Err.
    # This does not identify the underlying field in the captured header.
    tx = TX.read_text(encoding="utf-8").replace('pub a: [u64; 8],', 'pub a: Option<u64>, pub other: [u64; 6],')
    (out/'rethp.rs').write_text(tx, encoding="utf-8")
    # x86-64 max_align_t for tikv-jemallocator 0.6.0. SystemTx needs 16.
    (out/'jem_shim.rs').write_text(SHIM.read_text(encoding="utf-8").replace('align() <= 8', 'align() <= 16'), encoding="utf-8")
    row = ROW.read_text(encoding="utf-8")
    model = row[:row.index('/// Keep element destruction')] + row[row.index('use rows::*;'):row.index('#[repr(C)]\npub struct Failure')]
    model = model.replace('Entries<SystemTx>', 'Vec<SystemTx>').replace('tikv_jemallocator::Jemalloc', 'jem_shim::JemShim')
    reader = READER.read_text(encoding="utf-8")
    start = reader.index('pub enum ReaderError {')
    error = reader[start:reader.index('\n}', start)+2]
    (out/'point.rs').write_text(model + error + '\n' + (HERE/'point.rs').read_text(encoding="utf-8"), encoding="utf-8")


def build(out):
    compose(out)
    env = dict(os.environ, TMPDIR=str(out), RAYON_NUM_THREADS='1', CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true')

    def run(cmd):
        subprocess.run(cmd, cwd=out, env=env, check=True)

    def library(name, source, *args, edition=2024):
        run(RUST + [f'--edition={edition}', '-Ccodegen-units=1', '--crate-type=rlib',
                    '--crate-name', name, '--cap-lints=allow', *args, source])

    library('jem_shim', 'jem_shim.rs')
    library('anyhow', ANYHOW/'src/lib.rs', '--cfg', 'feature="std"', '--cfg', 'std_backtrace', edition=2018)
    library('once_cell', ONCE/'src/lib.rs', '--cfg', 'feature="std"', '--cfg', 'feature="alloc"',
            '--cfg', 'feature="race"', edition=2021)
    library('rethp', 'rethp.rs')
    library('hlevm', BLOCK, '--extern', 'rethp=librethp.rlib', '--extern', 'once_cell=libonce_cell.rlib')
    args = ['--edition=2024', '-Clink-arg=-Wl,--threads=1', '-L', '.']
    for name in ['jem_shim', 'rethp', 'hlevm', 'anyhow']:
        args.extend(['--extern', f'{name}=lib{name}.rlib'])
    run(RUST + args + ['--crate-type=bin', '--crate-name=point_result', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps',
                       '-Cllvm-args=-inline-threshold=260', 'point.rs'])


def test(out):
    # Recompile a separate test fixture with a constructor for the private
    # Bytes fields. No actual payload access. Use Rust's normal allocator.
    tmp = out/'tests'
    tmp.mkdir()
    for filename in ['point.rs', 'rethp.rs']:
        (tmp/filename).write_bytes((out/filename).read_bytes())
    (tmp/'cases.rs').write_bytes((HERE/'cases.rs').read_bytes())
    source = tmp/'point.rs'
    source.write_text(source.read_text(encoding="utf-8").replace('#[global_allocator]', '#[cfg(not(test))]\n#[global_allocator]'), encoding="utf-8")
    with (tmp/'rethp.rs').open('a') as f:
        f.write("""
pub fn fixture(vtable: &'static Vtable, len: usize) -> Bytes {
    static BUF: [u8; 16] = [0; 16];
    assert!(len <= BUF.len());
    Bytes { ptr: BUF.as_ptr(), len, data: AtomicPtr::new(std::ptr::null_mut()), vtable }
}
""")
    env = dict(os.environ, TMPDIR=str(tmp), RAYON_NUM_THREADS='1')
    flags = ['rustc', '+1.95.0', '--edition=2024', '-Ccodegen-units=1', '-Coverflow-checks=yes']
    def run(args):
        subprocess.run(flags+args, cwd=tmp, env=env, check=True)
    run(['--crate-type=rlib', 'rethp.rs'])
    run(['--crate-type=rlib', '--crate-name=hlevm', BLOCK, '--extern', 'rethp=librethp.rlib',
         '--extern', 'once_cell=../libonce_cell.rlib'])
    run(['--test', 'point.rs', '-L', '.', '-L', '..', '--extern', 'hlevm=libhlevm.rlib',
         '--extern', 'rethp=librethp.rlib', '--extern', 'anyhow=../libanyhow.rlib',
         '-Clink-arg=-Wl,--threads=1', '-o', 'owned'])
    subprocess.run(['./owned', '--test-threads=1'], cwd=tmp, env=env, check=True)
