"""Build two report links and a map control. Never execute the links."""
import os
from pathlib import Path
import runpy
import subprocess

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
FRAME = ITEMS / 'RE-012-node115-json-framing'
WORK = ROOT / 'work/sequence-3911'
NET = ROOT / 'src/net-utils'
BASE = ROOT / 'src/node115-base'
COMMON = ['--locked', '--offline', '--release', '-j2']


def libraries():
    subprocess.run(['cargo', '+1.95.0', 'build', *COMMON,
                    '--manifest-path', str(NET/'Cargo.toml'),
                    '--features', 'tcp-reports,profiled-lock,tokio-permits,serde_json/raw_value',
                    '--target-dir', str(WORK/'net')],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO='thin',
                            CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                            CARGO_PROFILE_RELEASE_PANIC='unwind',
                            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true'), check=True)
    # Keep the same vendored allocator closure as the parent drain.
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--bin', 'report-rows', *COMMON,
                    '--manifest-path', str(ITEMS/'RE-012-i3911-writer-drain/Cargo.toml'),
                    '--target-dir', str(WORK/'alloc'), '--', '-C', 'link-arg=-Wl,--emit-relocs'],
                   check=True)


def report():
    lock = (NET/'src/rw_lock.rs').read_text(encoding="utf-8")
    source = (NET/'src/rw_lock/report.rs').read_text(encoding="utf-8")
    fields = lock[lock.index('pub struct WriterDelay'):lock.index('impl WriterDelay {')]
    payload = source[source.index('impl Serialize for WriterDelay'):source.index('struct DelayReport')]
    # Keep the two storage cases, next() and size_hint() intact. Dropping
    # the inline hints changes whether LLVM shares the empty traversal.
    base = (BASE/'src/l1_map.rs').read_text(encoding="utf-8")
    iterator = base[base.index("pub enum Iter<'a"):base.index(
        "impl<K, V> L1Map<K, V> {\n    pub fn iter")]
    assert iterator.count('#[inline]') == 2
    return ('use node115_base::l1_map::L1Map;\nuse std::collections::btree_map;\n'
            + iterator.replace('#[inline]', '') + fields + payload
            + (HERE/'sequence.rs').read_text(encoding="utf-8"))


def compile_link(label):
    out = WORK/label
    out.mkdir(exist_ok=True)
    runpy.run_path(str(FRAME/'build.py'))['sources'](out, None)
    frame = (FRAME/'frame.rs').read_text(encoding="utf-8").replace('../../../src/', str(ROOT/'src')+'/')
    frame = frame.replace('source_base', 'node115_base')
    marker = '    include!(env!("PRODUCTION_LOGS"));'
    assert frame.count(marker) == frame.count('black_box((\n') == 1
    body = report()
    if label == 'map':
        body = body.replace('collect_seq(entries)', 'collect_map(entries)')
    frame = frame.replace(marker, marker+'\n'+body)
    frame = frame.replace('black_box((\n',
                          'black_box((\n            write::<DelayReport> as Writer<DelayReport>,\n')
    (out/'line.rs').write_text(frame, encoding="utf-8")
    deps, alloc = (WORK/name/'release/deps' for name in ('net', 'alloc'))
    args = ['rustc', '+1.95.0', '--edition=2021', '--crate-name', 'line', '-Copt-level=3',
            '-Coverflow-checks=yes', '-Clto=thin', '-Clink-arg=-Wl,--emit-relocs',
            '-L', 'dependency='+str(deps), '-L', 'dependency='+str(alloc)]
    for name in ('node115_base', 'serde', 'serde_json', 'tikv_jemallocator',
                 'chrono', 'anyhow', 'net_utils'):
        lib, = (alloc if name == 'tikv_jemallocator' else deps).glob('lib'+name+'-*.rlib')
        args.extend(['--extern', name+'='+str(lib)])
    subprocess.run(args+['-Ccodegen-units=16', str(out/'line.rs'), '-o', str(out/'line')],
                   env=dict(os.environ, PRODUCTION_LOGS=str(out/'logs.rs'),
                            PRODUCTION_FRAME=str(out/'frame.rs')), check=True)


def tests():
    path = WORK/'tests.rs'
    path.write_text('use serde::{Serialize, Serializer};\n' + report()
                    + (HERE/'cases.rs').read_text(encoding="utf-8"), encoding="utf-8")
    deps = WORK/'net/release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', '-Copt-level=3', '-Clto=thin',
            '-Coverflow-checks=yes', '-L', 'dependency='+str(deps)]
    for name in ('node115_base', 'serde', 'serde_json'):
        lib, = deps.glob('lib'+name+'-*.rlib')
        args.extend(['--extern', name+'='+str(lib)])
    subprocess.run(args+[str(path), '-o', str(WORK/'tests')], check=True)
    subprocess.run([str(WORK/'tests'), '--test-threads=1'], check=True)


if __name__ == '__main__':
    libraries()
    for label in ('a', 'b', 'map'):
        compile_link(label)
    tests()
