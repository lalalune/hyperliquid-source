"""Recompile the lock report with the established JSON line roots. Do not execute it."""
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FRAME = ROOT / 'research/work-items/RE-012-node115-json-framing'
RW = ROOT / 'src/net-utils/src/rw_lock'


def build(work, out, control=False, source=None):
    out.mkdir()
    runpy.run_path(str(FRAME / 'build.py'))['sources'](out, None)
    # Pinned copy of src/net-utils/src/rw_lock/report.rs before 043376195c (collect_map form).
    source = source or (HERE / 'delay_report.rs').read_text(encoding="utf-8")
    stats = RW.with_suffix('.rs').read_text(encoding="utf-8")
    fields = stats[stats.index('pub struct WriterDelay'):stats.index('impl WriterDelay {')]
    impl = source[source.index('impl Serialize for WriterDelay'):source.index('fn line(')]
    if control:
        impl = impl.replace('"total"', '"Total"')
    frame = (FRAME / 'frame.rs').read_text(encoding="utf-8").replace('../../../src/', str(ROOT / 'src') + '/')
    marker = '    include!(env!("PRODUCTION_LOGS"));'
    assert frame.count(marker) == frame.count('black_box((\n') == 1
    frame = frame.replace(marker, marker + '\nuse source_base::l1_map::{L1Map, Iter};\n' + fields + impl)
    frame = frame.replace('black_box((\n', 'black_box((\n            write::<DelayReport> as Writer<DelayReport>,\n')
    (out / 'driver.rs').write_text(frame, encoding="utf-8")
    deps = work / 'locked/release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
            '--crate-name=line', '--crate-type=bin', '--emit=obj', '-Crelocation-model=pie',
            '-Ccodegen-units=3', '-Clto=thin', '--out-dir', str(out)]
    for name in ('node115_base', 'anyhow', 'chrono', 'serde', 'serde_json', 'tikv_jemallocator', 'net_utils'):
        lib, = deps.glob('lib' + name + '-*.rlib')
        label = 'source_base' if name == 'node115_base' else name
        args += ['--extern', f'{label}={lib}']
    subprocess.run(args + ['-L', 'dependency=' + str(deps), str(out / 'driver.rs')], check=True,
                   env=dict(os.environ, PRODUCTION_LOGS=str(out / 'logs.rs'),
                            PRODUCTION_FRAME=str(out / 'frame.rs')))


if __name__ == '__main__':
    work = Path(sys.argv[1]).resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release',
                    '--manifest-path', str(HERE / 'Cargo.toml'), '--target-dir', str(work / 'locked')],
                   env=dict(os.environ, RUSTFLAGS='-Csave-temps'), check=True)
    build(work, work / 'valid')
    build(work, work / 'control', True)
